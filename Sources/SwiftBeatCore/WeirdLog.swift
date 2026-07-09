import Foundation

/// One `weird.log` line — a protocol anomaly Zeek couldn't attribute to
/// a normal event: a malformed header, a bad checksum, a reassembly gap.
/// Deliberately small; `notice`/`peer` can follow if a consumer needs
/// them.
public struct WeirdRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String?
    public var originatorPort: UInt16?
    public var responderAddress: String?
    public var responderPort: UInt16?
    /// The anomaly name, Zeek-style (`bad_IP_checksum`, `truncated_header`,
    /// `content_gap`, `decode_failure`).
    public var name: String
    /// Optional extra context (the decoder's reason, the gap size, …).
    public var addl: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case name, addl
    }

    public init(
        ts: Double,
        name: String,
        addl: String? = nil,
        uid: String? = nil,
        originatorAddress: String? = nil,
        originatorPort: UInt16? = nil,
        responderAddress: String? = nil,
        responderPort: UInt16? = nil
    ) {
        self.ts = ts
        self.name = name
        self.addl = addl
        self.uid = uid
        self.originatorAddress = originatorAddress
        self.originatorPort = originatorPort
        self.responderAddress = responderAddress
        self.responderPort = responderPort
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "name", "addl",
    ].joined(separator: "\t")

    public var logLine: String {
        func cell(_ s: String?) -> String { s ?? "-" }
        return [
            String(format: "%.6f", ts), cell(uid),
            cell(originatorAddress), cell(originatorPort.map(String.init)),
            cell(responderAddress), cell(responderPort.map(String.init)),
            name, cell(addl),
        ].joined(separator: "\t")
    }
}
