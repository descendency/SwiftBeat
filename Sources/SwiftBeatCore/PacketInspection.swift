import Foundation

/// The eight TCP control-flag bits, in header order (bit 0 = FIN),
/// so `rawValue` equals the flags byte of the TCP header.
public struct TCPFlags: OptionSet, Sendable, Hashable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let fin = TCPFlags(rawValue: 1 << 0)
    public static let syn = TCPFlags(rawValue: 1 << 1)
    public static let rst = TCPFlags(rawValue: 1 << 2)
    public static let psh = TCPFlags(rawValue: 1 << 3)
    public static let ack = TCPFlags(rawValue: 1 << 4)
    public static let urg = TCPFlags(rawValue: 1 << 5)
    public static let ece = TCPFlags(rawValue: 1 << 6)
    public static let cwr = TCPFlags(rawValue: 1 << 7)
}

/// The fields of a decoded packet that detection rules match against.
///
/// A plain value type (no SwiftPacket types) so the detection engine can
/// match against it without importing the capture stack, and tests can
/// build one directly.
public struct PacketInspection: Sendable {
    public enum Transport: Equatable, Sendable {
        case tcp, udp, icmp
        case other(UInt8)

        public var name: String {
            switch self {
            case .tcp: "tcp"
            case .udp: "udp"
            case .icmp: "icmp"
            case .other(let number): "ip-proto-\(number)"
            }
        }
    }

    public let sourceAddress: String
    public let destinationAddress: String
    /// Numeric IPv4 form for CIDR matching; nil for IPv6.
    public let sourceIPv4: UInt32?
    public let destinationIPv4: UInt32?
    public let isIPv6: Bool
    public let transport: Transport
    /// nil for protocols without ports (e.g. ICMP).
    public let sourcePort: UInt16?
    public let destinationPort: UInt16?
    public let payload: Data
    public let timestamp: Date
    public let byteCount: Int
    /// ICMP message type/code; nil for non-ICMP packets. Matched by the
    /// `itype`/`icode` rule keywords.
    public let icmpType: UInt8?
    public let icmpCode: UInt8?
    /// IPv4 TTL or IPv6 hop limit, for the `ttl` keyword.
    public let ipTTL: UInt8?
    /// TCP control flags, for the `flags`/`tcp.flags` keyword; nil for
    /// non-TCP packets.
    public let tcpFlags: TCPFlags?

    public init(
        sourceAddress: String,
        destinationAddress: String,
        sourceIPv4: UInt32? = nil,
        destinationIPv4: UInt32? = nil,
        isIPv6: Bool = false,
        transport: Transport,
        sourcePort: UInt16? = nil,
        destinationPort: UInt16? = nil,
        payload: Data = Data(),
        timestamp: Date = Date(),
        byteCount: Int = 0,
        icmpType: UInt8? = nil,
        icmpCode: UInt8? = nil,
        ipTTL: UInt8? = nil,
        tcpFlags: TCPFlags? = nil
    ) {
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
        self.sourceIPv4 = sourceIPv4
        self.destinationIPv4 = destinationIPv4
        self.isIPv6 = isIPv6
        self.transport = transport
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.payload = payload
        self.timestamp = timestamp
        self.byteCount = byteCount
        self.icmpType = icmpType
        self.icmpCode = icmpCode
        self.ipTTL = ipTTL
        self.tcpFlags = tcpFlags
    }

    /// Parses a dotted-quad IPv4 string into a big-endian `UInt32`.
    public static func parseIPv4(_ text: String) -> UInt32? {
        let octets = text.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for octet in octets {
            guard let byte = UInt8(octet) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        return value
    }
}
