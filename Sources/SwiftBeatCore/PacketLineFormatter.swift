import SwiftPacketCore

/// One captured packet, rendered for display and accounting.
public struct PacketRecord: Sendable {
    /// Human-readable one-line summary, e.g.
    /// `#3    74 B  192.168.1.10:54321 → 8.8.8.8:53  Ethernet | IPv4 | UDP | DNS`
    public let line: String
    /// The highest decoded layer's name ("DNS", "TCP", …), used for the
    /// end-of-capture protocol breakdown.
    public let topLayer: String
    /// On-wire size in bytes.
    public let bytes: Int
}

/// Formats captured packets into one-line summaries.
///
/// Uses `packet.summary` for the layer chain and, when an IP layer is
/// present, prefixes source → destination endpoints (with ports when a
/// transport layer is present). Assumes TCP exposes
/// `sourcePort`/`destinationPort` and IPv6 exposes
/// `sourceAddress`/`destinationAddress`, symmetric with the UDP and
/// IPv4 properties shown in SwiftPacket's README.
public struct PacketLineFormatter {
    private let registry: DecoderRegistry

    public init(registry: DecoderRegistry = .standard) {
        self.registry = registry
    }

    public func record(index: Int, for captured: CapturedPacket) -> PacketRecord {
        let packet = captured.decoded(using: registry)
        let summary = packet.summary
        let bytes = captured.data.count

        var line = "#\(index)\t\(bytes) B"
        if let endpoints = endpoints(of: packet) {
            line += "\t\(endpoints)"
        }
        line += "\t\(summary)"

        // "Ethernet | IPv4 | UDP | DNS" → "DNS"
        let topLayer = summary
            .components(separatedBy: " | ")
            .last?
            .trimmingCharacters(in: .whitespaces) ?? "Unknown"

        return PacketRecord(line: line, topLayer: topLayer, bytes: bytes)
    }

    /// "src[:port] → dst[:port]" when the packet has an IP layer.
    private func endpoints(of packet: Packet) -> String? {
        let ports = transportPorts(of: packet)
        let source: String
        let destination: String

        if let ip = packet.layer(IPv4.self) {
            source = String(describing: ip.sourceAddress)
            destination = String(describing: ip.destinationAddress)
        } else if let ip = packet.layer(IPv6.self) {
            source = String(describing: ip.sourceAddress)
            destination = String(describing: ip.destinationAddress)
        } else {
            return nil
        }

        if let (sourcePort, destinationPort) = ports {
            return "\(source):\(sourcePort) → \(destination):\(destinationPort)"
        }
        return "\(source) → \(destination)"
    }

    private func transportPorts(of packet: Packet) -> (UInt16, UInt16)? {
        if let tcp = packet.layer(TCP.self) {
            return (tcp.sourcePort, tcp.destinationPort)
        }
        if let udp = packet.layer(UDP.self) {
            return (udp.sourcePort, udp.destinationPort)
        }
        return nil
    }
}
