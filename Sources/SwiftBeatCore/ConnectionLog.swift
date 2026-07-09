import Foundation

/// Generates Zeek-style connection identifiers: a `C` prefix followed by
/// 17 base62 characters (~101 bits of randomness), e.g. `CHhAvVGS1DHFj…`.
/// Every log record for a connection carries this UID, so records across
/// different logs (conn, http, dns, …) can be correlated.
public enum ConnectionUID {
    private static let alphabet = Array(
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )

    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        var uid = "C"
        for _ in 0..<17 {
            uid.append(alphabet[Int.random(in: 0..<alphabet.count, using: &generator)])
        }
        return uid
    }
}

/// One connection summarized in Zeek `conn.log` form: the 5-tuple, a
/// stable UID, byte/packet counts per direction, and a compact
/// TCP-state summary (`conn_state` + `history`).
///
/// This is a faithful subset of Zeek's schema — it omits fields that
/// require state SwiftBeat doesn't track yet (`local_orig`,
/// `missed_bytes`, `tunnel_parents`). `orig_bytes`/`resp_bytes` are the
/// L4 payload totals (accurate for TCP; 0 for UDP, whose payload the
/// capture layer doesn't expose), while `orig_ip_bytes`/`resp_ip_bytes`
/// are on-wire frame totals.
public struct ConnectionRecord: Codable, Sendable, Equatable {
    public let ts: Double
    public let uid: String
    public let originatorAddress: String
    public let originatorPort: UInt16
    public let responderAddress: String
    public let responderPort: UInt16
    public let proto: String
    public let service: String?
    public let duration: Double
    public let originatorBytes: Int
    public let responderBytes: Int
    public let connectionState: String
    public let history: String
    public let originatorPackets: Int
    public let originatorIPBytes: Int
    public let responderPackets: Int
    public let responderIPBytes: Int
    /// The Community ID flow hash for cross-tool correlation; nil for a
    /// record whose 5-tuple couldn't be hashed (unknown transport).
    public let communityID: String?

    enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case proto, service, duration
        case originatorBytes = "orig_bytes"
        case responderBytes = "resp_bytes"
        case connectionState = "conn_state"
        case history
        case originatorPackets = "orig_pkts"
        case originatorIPBytes = "orig_ip_bytes"
        case responderPackets = "resp_pkts"
        case responderIPBytes = "resp_ip_bytes"
        case communityID = "community_id"
    }

    public init(
        ts: Double, uid: String,
        originatorAddress: String, originatorPort: UInt16,
        responderAddress: String, responderPort: UInt16,
        proto: String, service: String?, duration: Double,
        originatorBytes: Int, responderBytes: Int,
        connectionState: String, history: String,
        originatorPackets: Int, originatorIPBytes: Int,
        responderPackets: Int, responderIPBytes: Int,
        communityID: String? = nil
    ) {
        self.ts = ts
        self.uid = uid
        self.originatorAddress = originatorAddress
        self.originatorPort = originatorPort
        self.responderAddress = responderAddress
        self.responderPort = responderPort
        self.proto = proto
        self.service = service
        self.duration = duration
        self.originatorBytes = originatorBytes
        self.responderBytes = responderBytes
        self.connectionState = connectionState
        self.history = history
        self.originatorPackets = originatorPackets
        self.originatorIPBytes = originatorIPBytes
        self.responderPackets = responderPackets
        self.responderIPBytes = responderIPBytes
        self.communityID = communityID
    }

    /// Tab-separated column names, in `logLine` order.
    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes",
        "conn_state", "history", "orig_pkts", "orig_ip_bytes",
        "resp_pkts", "resp_ip_bytes", "community_id",
    ].joined(separator: "\t")

    /// One tab-separated `conn.log` line (`-` for empty fields, Zeek-style).
    public var logLine: String {
        [
            String(format: "%.6f", ts), uid,
            originatorAddress, String(originatorPort),
            responderAddress, String(responderPort),
            proto, service ?? "-",
            String(format: "%.6f", duration),
            String(originatorBytes), String(responderBytes),
            connectionState, history.isEmpty ? "-" : history,
            String(originatorPackets), String(originatorIPBytes),
            String(responderPackets), String(responderIPBytes),
            communityID ?? "-",
        ].joined(separator: "\t")
    }
}
