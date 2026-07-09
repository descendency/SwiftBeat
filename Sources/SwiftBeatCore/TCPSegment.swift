import Foundation
import SwiftPacket

/// The reassembly-relevant facts from one TCP packet.
public struct TCPSegment: Sendable {
    public let key: FlowKey
    public let source: Endpoint
    public let destination: Endpoint
    public let sequence: UInt32
    public let syn: Bool
    public let ack: Bool
    public let fin: Bool
    public let rst: Bool
    public let payload: Data
    /// On-wire size, for accounting.
    public let bytes: Int

    /// Memberwise init, used by tests to build segments directly.
    init(
        key: FlowKey,
        source: Endpoint,
        destination: Endpoint,
        sequence: UInt32,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        payload: Data = Data(),
        bytes: Int = 0
    ) {
        self.key = key
        self.source = source
        self.destination = destination
        self.sequence = sequence
        self.syn = syn
        self.ack = ack
        self.fin = fin
        self.rst = rst
        self.payload = payload
        self.bytes = bytes
    }

    /// Extracts a segment from a captured packet, or nil when there's
    /// no TCP layer (or no IP layer to key it by). Decodes once.
    public init?(captured: CapturedPacket, registry: DecoderRegistry) {
        let packet = captured.decoded(using: registry)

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

        guard let tcp = packet.layer(TCP.self) else {
            return nil
        }

        let source = Endpoint(address: sourceAddress, port: tcp.sourcePort)
        let destination = Endpoint(address: destinationAddress, port: tcp.destinationPort)
        self.key = FlowKey(transport: "tcp", between: source, and: destination)
        self.source = source
        self.destination = destination
        self.sequence = tcp.sequenceNumber
        self.syn = tcp.syn
        self.ack = tcp.ack
        self.fin = tcp.fin
        self.rst = tcp.rst
        self.payload = tcp.payload
        self.bytes = captured.byteCount
    }
}

/// Identifies one TCP connection by its client and server endpoints.
/// The client is the side that sent the SYN (or, for a capture that
/// missed the handshake, the first side we saw send a segment).
public struct TCPConnectionID: Hashable, Sendable, CustomStringConvertible {
    public let client: Endpoint
    public let server: Endpoint

    public var description: String {
        "\(client) → \(server)"
    }
}

/// Which half of a connection a reassembled byte range belongs to.
public enum TCPDirection: String, Codable, Sendable {
    case clientToServer
    case serverToClient
}

/// Why a connection ended.
public enum TCPCloseReason: String, Codable, Sendable {
    /// Both directions closed cleanly with FIN.
    case finished
    /// A RST abruptly terminated the connection.
    case reset
    /// No packets for longer than the idle timeout.
    case timedOut
    /// Still open when the capture ended.
    case captureEnded
}

/// The reassembler's output: an ordered stream of lifecycle and data
/// events. Analyzers (Phase 5's HTTP parser) consume these, treating
/// `.data` payloads as a contiguous byte stream per direction.
public enum TCPStreamEvent: Sendable {
    /// A new connection was seen.
    case opened(TCPConnectionID)
    /// Ordered, de-duplicated bytes for one direction.
    case data(TCPConnectionID, TCPDirection, Data)
    /// A gap the reassembler gave up on (capture loss); `Int` bytes are
    /// missing before the data that follows.
    case gap(TCPConnectionID, TCPDirection, Int)
    /// The connection ended.
    case closed(TCPConnectionID, TCPCloseReason)
}
