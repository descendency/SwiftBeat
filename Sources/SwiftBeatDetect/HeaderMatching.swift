import Foundation
import SwiftBeatCore

/// Evaluates a rule header against a packet. Kept separate from the
/// engine so the matching rules are unit-testable in isolation.
struct HeaderMatcher {
    let variables: VariableTable

    /// Which orientation of a rule header matched a packet.
    enum Orientation: Equatable, Sendable {
        /// The packet flows source→destination as written (client→server
        /// for a `->` rule).
        case forward
        /// The packet flows in the reversed orientation (only possible
        /// for `<>` rules).
        case reversed
    }

    /// The orientation in which `rule`'s header matches `packet`, or nil
    /// if it doesn't match. For `<>` rules the forward orientation is
    /// tried first.
    ///
    /// A packet alone does not show its application protocol, so a rule for
    /// one only matches if the caller checks that protocol itself and passes
    /// `assumingProtocol`.
    func match(_ header: RuleHeader, _ packet: PacketInspection, assumingProtocol: Bool = false) -> Orientation? {
        let isAssumed = assumingProtocol && header.proto.isApplicationLayer
            && (packet.transport == .tcp || packet.transport == .udp)
        guard isAssumed || protocolMatches(header.proto, packet.transport) else { return nil }

        if orientationMatches(
            sourceAddr: header.source, sourcePort: header.sourcePort,
            destAddr: header.destination, destPort: header.destinationPort,
            packet: packet, reversed: false
        ) {
            return .forward
        }

        if header.direction == .bidirectional,
           orientationMatches(
               sourceAddr: header.source, sourcePort: header.sourcePort,
               destAddr: header.destination, destPort: header.destinationPort,
               packet: packet, reversed: true
           ) {
            return .reversed
        }
        return nil
    }

    /// True when `rule`'s header matches `packet` in either orientation.
    func matches(_ header: RuleHeader, _ packet: PacketInspection) -> Bool {
        match(header, packet) != nil
    }

    private func orientationMatches(
        sourceAddr: AddressSpec, sourcePort: PortSpec,
        destAddr: AddressSpec, destPort: PortSpec,
        packet: PacketInspection, reversed: Bool
    ) -> Bool {
        let pktSrcAddr = reversed ? packet.destinationAddress : packet.sourceAddress
        let pktSrcV4 = reversed ? packet.destinationIPv4 : packet.sourceIPv4
        let pktSrcPort = reversed ? packet.destinationPort : packet.sourcePort
        let pktDstAddr = reversed ? packet.sourceAddress : packet.destinationAddress
        let pktDstV4 = reversed ? packet.sourceIPv4 : packet.destinationIPv4
        let pktDstPort = reversed ? packet.sourcePort : packet.destinationPort

        return addressMatches(sourceAddr, string: pktSrcAddr, v4: pktSrcV4)
            && portMatches(sourcePort, pktSrcPort)
            && addressMatches(destAddr, string: pktDstAddr, v4: pktDstV4)
            && portMatches(destPort, pktDstPort)
    }

    func protocolMatches(_ proto: RuleProtocol, _ transport: PacketInspection.Transport) -> Bool {
        switch proto {
        case .ip: true                       // matches any IP packet
        case .tcp: transport == .tcp
        case .udp: transport == .udp
        case .icmp: transport == .icmp
        // App-layer protos are matched on transactions, not packets.
        case .http, .dns, .tls, .other: false
        }
    }

    func addressMatches(_ spec: AddressSpec, string: String, v4: UInt32?) -> Bool {
        switch spec {
        case .any:
            return true
        case .variable(let name):
            return addressMatches(variables.address(for: name), string: string, v4: v4)
        case .ipv4(let network):
            guard let v4 else { return false }
            return network.contains(v4)
        case .ipv6(let raw):
            return raw == string
        case .list(let items):
            return items.contains { addressMatches($0, string: string, v4: v4) }
        case .negated(let inner):
            return !addressMatches(inner, string: string, v4: v4)
        }
    }

    func portMatches(_ spec: PortSpec, _ port: UInt16?) -> Bool {
        switch spec {
        case .any:
            return true
        case .variable(let name):
            return portMatches(variables.port(for: name), port)
        case .single(let value):
            return port == value
        case .range(let lower, let upper):
            guard let port else { return false }
            if let lower, port < lower { return false }
            if let upper, port > upper { return false }
            return true
        case .list(let items):
            return items.contains { portMatches($0, port) }
        case .negated(let inner):
            return !portMatches(inner, port)
        }
    }

    // MARK: Transaction matching

    /// Matches a rule header against an app-layer transaction, treating
    /// the client as the source and the server as the destination.
    func matchesTransaction(_ header: RuleHeader, _ tx: InspectableTransaction) -> Bool {
        guard protocolMatchesTransaction(header.proto, tx) else { return false }

        if transactionOrientation(header, tx, reversed: false) { return true }
        if header.direction == .bidirectional {
            return transactionOrientation(header, tx, reversed: true)
        }
        return false
    }

    private func transactionOrientation(
        _ header: RuleHeader, _ tx: InspectableTransaction, reversed: Bool
    ) -> Bool {
        let srcAddr = reversed ? tx.serverAddress : tx.clientAddress
        let srcV4 = reversed ? tx.serverIPv4 : tx.clientIPv4
        let srcPort = reversed ? tx.serverPort : tx.clientPort
        let dstAddr = reversed ? tx.clientAddress : tx.serverAddress
        let dstV4 = reversed ? tx.clientIPv4 : tx.serverIPv4
        let dstPort = reversed ? tx.clientPort : tx.serverPort

        return addressMatches(header.source, string: srcAddr, v4: srcV4)
            && portMatches(header.sourcePort, srcPort)
            && addressMatches(header.destination, string: dstAddr, v4: dstV4)
            && portMatches(header.destinationPort, dstPort)
    }

    private func protocolMatchesTransaction(
        _ proto: RuleProtocol, _ tx: InspectableTransaction
    ) -> Bool {
        switch proto {
        case .http: tx.proto == .http
        case .dns: tx.proto == .dns
        case .tls: tx.proto == .tls
        case .tcp: tx.transport == "tcp"
        case .udp: tx.transport == "udp"
        case .ip: true
        case .other: tx.proto == proto
        case .icmp: false
        }
    }
}
