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
