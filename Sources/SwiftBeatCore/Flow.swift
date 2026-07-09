import Foundation
import SwiftPacket

/// One side of a conversation: an IP address and (when the transport
/// has one) a port. `port == 0` means "no port" (non-TCP/UDP traffic).
public struct Endpoint: Hashable, Comparable, Codable, Sendable, CustomStringConvertible {
    public let address: String
    public let port: UInt16

    public init(address: String, port: UInt16) {
        self.address = address
        self.port = port
    }

    public var description: String {
        port == 0 ? address : "\(address):\(port)"
    }

    public static func < (lhs: Endpoint, rhs: Endpoint) -> Bool {
        (lhs.address, lhs.port) < (rhs.address, rhs.port)
    }
}

/// Identifies a bidirectional flow: transport label plus the two
/// endpoints in canonical (sorted) order, so both directions of a
/// conversation hash to the same key.
public struct FlowKey: Hashable, Sendable {
    public let transport: String
    public let a: Endpoint
    public let b: Endpoint

    public init(transport: String, between x: Endpoint, and y: Endpoint) {
        self.transport = transport
        if x <= y {
            self.a = x
            self.b = y
        } else {
            self.a = y
            self.b = x
        }
    }
}

/// The flow-relevant facts extracted from one captured packet.
public struct FlowSample: Sendable {
    public let key: FlowKey
    /// The packet's actual source endpoint (pre-normalization), used
    /// to attribute the packet to the out or in direction.
    public let sourceEndpoint: Endpoint
    public let bytes: Int

    public init(key: FlowKey, sourceEndpoint: Endpoint, bytes: Int) {
        self.key = key
        self.sourceEndpoint = sourceEndpoint
        self.bytes = bytes
    }

    /// Extracts a sample from a captured packet, or returns nil for
    /// non-IP traffic (ARP, etc.), which flow accounting ignores.
    ///
    /// Non-TCP/UDP IP traffic is tracked with port 0 under its IANA
    /// protocol name ("icmp", "gre", …; "proto-N" when unnamed), read
    /// uniformly from either IP version via `Packet.ipProtocol`.
    public init?(captured: CapturedPacket, registry: DecoderRegistry) {
        self.init(
            packet: captured.decoded(using: registry),
            bytes: captured.byteCount
        )
    }

    /// Extraction from an already-decoded packet, so callers that need
    /// several views of one packet (e.g. flow + DNS) decode only once.
    init?(packet: Packet, bytes: Int) {

        let sourceAddress: String
        let destinationAddress: String
        if let ip = packet.layer(IPv4.self) {
            sourceAddress = String(describing: ip.sourceAddress)
            destinationAddress = String(describing: ip.destinationAddress)
        } else if let ip = packet.layer(IPv6.self) {
            sourceAddress = String(describing: ip.sourceAddress)
            destinationAddress = String(describing: ip.destinationAddress)
        } else {
            return nil
        }

        let transport: String
        let sourcePort: UInt16
        let destinationPort: UInt16
        if let tcp = packet.layer(TCP.self) {
            transport = "tcp"
            sourcePort = tcp.sourcePort
            destinationPort = tcp.destinationPort
        } else if let udp = packet.layer(UDP.self) {
            transport = "udp"
            sourcePort = udp.sourcePort
            destinationPort = udp.destinationPort
        } else {
            transport = packet.ipProtocol.map { String(describing: $0).lowercased() } ?? "other"
            sourcePort = 0
            destinationPort = 0
        }

        let source = Endpoint(address: sourceAddress, port: sourcePort)
        let destination = Endpoint(address: destinationAddress, port: destinationPort)
        self.key = FlowKey(transport: transport, between: source, and: destination)
        self.sourceEndpoint = source
        self.bytes = bytes
    }
}

/// One emitted flow record — either a periodic snapshot of a live flow
/// (`.active`, cumulative counts) or the final word on a flow that
/// expired or was flushed (`.closed`).
public struct FlowRecord: Codable, Sendable {
    public enum Status: String, Codable, Sendable {
        case active
        case closed
    }

    public let transport: String
    /// The endpoint that sent the first packet of the flow.
    public let source: Endpoint
    public let destination: Endpoint
    /// Counts in the initiator → responder direction.
    public let packetsOut: Int
    public let bytesOut: Int
    /// Counts in the responder → initiator direction.
    public let packetsIn: Int
    public let bytesIn: Int
    /// Offsets in seconds from the start of the capture.
    public let firstSeenSeconds: Double
    public let lastSeenSeconds: Double
    public let status: Status

    public var textLine: String {
        let window = String(
            format: "%.2f–%.2f s",
            firstSeenSeconds, lastSeenSeconds
        )
        return "\(transport)\t\(source) → \(destination)"
            + "\tout \(packetsOut) pkt / \(bytesOut) B"
            + "\tin \(packetsIn) pkt / \(bytesIn) B"
            + "\t\(window)\t\(status.rawValue)"
    }
}

extension Duration {
    /// The duration as fractional seconds.
    var secondsDouble: Double {
        Double(components.seconds) + Double(components.attoseconds) / 1e18
    }
}
