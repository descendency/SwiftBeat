import Foundation

/// One analyzed file: its hashes, sniffed type, and size. A plain value
/// type (no analyzer internals) carried on a `TransactionEvent` and
/// written to `files.log`.
public struct FileInfo: Codable, Sendable, Equatable {
    /// A Zeek-style file id (`F` + base62).
    public var fuid: String
    /// The analyzer that produced the file (`HTTP`).
    public var source: String
    /// The sniffed MIME type, or nil if unrecognized.
    public var mimeType: String?
    /// Total body bytes seen (the whole body, even past the detection
    /// inspect limit — hashes cover all of it).
    public var totalBytes: Int
    public var md5: String
    public var sha256: String

    public init(
        fuid: String, source: String, mimeType: String?,
        totalBytes: Int, md5: String, sha256: String
    ) {
        self.fuid = fuid
        self.source = source
        self.mimeType = mimeType
        self.totalBytes = totalBytes
        self.md5 = md5
        self.sha256 = sha256
    }
}

/// One `files.log` line — a file seen in a transaction, linked to its
/// connection by `uid`.
public struct FilesLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var fuid: String
    public var uid: String?
    public var source: String
    public var mimeType: String?
    public var totalBytes: Int
    public var md5: String
    public var sha256: String

    private enum CodingKeys: String, CodingKey {
        case ts, fuid
        case uid = "conn_uid"
        case source
        case mimeType = "mime_type"
        case totalBytes = "total_bytes"
        case md5, sha256
    }

    public static let logHeader = [
        "ts", "fuid", "conn_uid", "source", "mime_type",
        "total_bytes", "md5", "sha256",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            String(format: "%.6f", ts), fuid, uid ?? "-", source,
            mimeType ?? "-", String(totalBytes), md5, sha256,
        ].joined(separator: "\t")
    }

    public init?(event: TransactionEvent, date: Date) {
        guard let file = event.file else { return nil }
        ts = date.timeIntervalSince1970
        fuid = file.fuid
        uid = event.uid
        source = file.source
        mimeType = file.mimeType
        totalBytes = file.totalBytes
        md5 = file.md5
        sha256 = file.sha256
    }
}
