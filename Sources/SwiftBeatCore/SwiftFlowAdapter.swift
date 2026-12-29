import Foundation
import SwiftFlowCore

// Keep the legacy document and policy projections separate from native log events.
extension NetworkEvent {
    /// Adapts one SwiftFlow event to SwiftBeat's bus event. Returns nil
    /// for `.file`: SwiftBeat carries the file on its transaction (via
    /// `TransactionEvent.files`), so the standalone file event is
    /// redundant here.
    init?(flowEvent: SwiftFlowCore.FlowEvent) {
        switch flowEvent {
        case .packet(let summary):
            self = .packet(PacketInspection(summary: summary))
        case .flow(let flow):
            self = .connection(ConnectionRecord(flow: flow))
        case .transaction(let transaction, let time):
            self = .transaction(TransactionEvent(transaction: transaction), time.wallClock)
        case .weird(let weird):
            self = .weird(WeirdRecord(weird: weird))
        case .file:
            // The file already rides on its transaction (`.file`).
            return nil
        case .activeFlows, .stream:
            // Periodic active-flow snapshots and raw reassembled-stream
            // bytes aren't part of SwiftBeat's connection-correlated bus;
            // the `flows`/`tcp` commands consume those events directly.
            return nil
        }
    }
}

// MARK: - Endpoint / transport helpers

extension Endpoint {
    init(_ endpoint: SwiftFlowCore.FlowEndpoint) {
        self.init(address: endpoint.address.description, port: endpoint.port)
    }
}

extension PacketInspection.Transport {
    init(_ proto: SwiftFlowCore.TransportProtocol) {
        switch proto {
        case .tcp: self = .tcp
        case .udp: self = .udp
        default: self = proto.isICMP ? .icmp : .other(proto.rawValue)
        }
    }
}

extension TCPFlags {
    /// SwiftFlow's `TCPFlagSet` shares SwiftBeat's low-byte bit layout
    /// (FIN=0 … CWR=7), so the raw byte carries straight across.
    init(_ flags: SwiftFlowCore.TCPFlagSet) {
        self.init(rawValue: UInt8(truncatingIfNeeded: flags.rawValue))
    }
}

// MARK: - Packet

extension PacketInspection {
    init(summary: SwiftFlowCore.PacketSummary) {
        let sourceAddress = summary.source.address.description
        let destinationAddress = summary.destination.address.description
        let isIPv6 = summary.source.address.isIPv6
        self.init(
            sourceAddress: sourceAddress,
            destinationAddress: destinationAddress,
            sourceIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(sourceAddress),
            destinationIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(destinationAddress),
            isIPv6: isIPv6,
            transport: PacketInspection.Transport(summary.transport),
            sourcePort: summary.source.port == 0 ? nil : summary.source.port,
            destinationPort: summary.destination.port == 0 ? nil : summary.destination.port,
            payload: summary.payload,
            timestamp: summary.time.wallClock,
            byteCount: summary.byteCount,
            icmpType: summary.icmpType,
            icmpCode: summary.icmpCode,
            ipTTL: summary.ttl,
            tcpFlags: summary.tcpFlags.map(TCPFlags.init)
        )
    }
}

// MARK: - Transaction

extension TransactionEvent {
    init(transaction tx: SwiftFlowCore.Transaction) {
        self.init(
            type: tx.type,
            transport: tx.transport.name,
            client: Endpoint(tx.client),
            server: Endpoint(tx.server),
            startSeconds: tx.start.secondsDouble,
            durationMilliseconds: tx.latency.map { $0.secondsDouble * 1000 },
            status: tx.status,
            query: tx.query,
            response: tx.response,
            bytesOut: tx.bytesOut,
            bytesIn: tx.bytesIn,
            uid: tx.uid,
            inspectionFields: tx.buffers
        )
        self.communityID = tx.communityID
        self.certificates = tx.certificates
        self.dnsAnswers = tx.dnsAnswers
        self.files = tx.files
    }
}
