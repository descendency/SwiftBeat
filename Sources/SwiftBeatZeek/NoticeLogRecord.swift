import Foundation

/// A notice raised by a policy — the notice framework's output, written
/// to `notice.log`. Kept intentionally small; richer sub/peer/action
/// fields can follow once policies need them.
public struct NoticeLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    /// A namespaced identifier, e.g. `HTTP::Missing_User_Agent`.
    public var note: String
    public var message: String
    public var uid: String?
    public var sourceAddress: String?
    public var destinationAddress: String?

    private enum CodingKeys: String, CodingKey {
        case ts, note
        case message = "msg"
        case uid
        case sourceAddress = "src"
        case destinationAddress = "dst"
    }

    public init(
        ts: Double,
        note: String,
        message: String,
        uid: String? = nil,
        sourceAddress: String? = nil,
        destinationAddress: String? = nil
    ) {
        self.ts = ts
        self.note = note
        self.message = message
        self.uid = uid
        self.sourceAddress = sourceAddress
        self.destinationAddress = destinationAddress
    }

    public static let logHeader = ["ts", "note", "msg", "uid", "src", "dst"]
        .joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(note)
        line.add(message)
        line.add(uid)
        line.add(sourceAddress)
        line.add(destinationAddress)
        return line.text
    }
}
