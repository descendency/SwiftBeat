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
    /// The connection that it is about, which only Zeek's layout writes.
    public var connection: Connection? = nil
    /// What the notice is about in short, as Zeek's `sub`. Only Zeek's layout writes it.
    public var subject: String? = nil
    /// The file that it is about, which only Zeek's layout writes.
    public var file: File? = nil

    public struct File: Sendable, Equatable {
        public var fuid: String
        public var mimeType: String?
        /// Where it comes from, such as the host and the path.
        public var description: String?

        public init(fuid: String, mimeType: String?, description: String?) {
            (self.fuid, self.mimeType, self.description) = (fuid, mimeType, description)
        }
    }

    public struct Connection: Sendable, Equatable {
        public var originatorAddress: String
        public var originatorPort: UInt16
        public var responderAddress: String
        public var responderPort: UInt16
        /// `tcp`, `udp` or `icmp`, if it is known.
        public var transport: String?

        public init(
            originatorAddress: String, originatorPort: UInt16, responderAddress: String, responderPort: UInt16,
            transport: String? = nil
        ) {
            self.originatorAddress = originatorAddress
            self.originatorPort = originatorPort
            self.responderAddress = responderAddress
            self.responderPort = responderPort
            self.transport = transport
        }
    }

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
        destinationAddress: String? = nil,
        connection: Connection? = nil,
        subject: String? = nil
    ) {
        self.connection = connection
        self.subject = subject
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
