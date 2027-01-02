import Foundation
import SwiftBeatCore

/// A fired rule: what matched, on which packet. Structured and
/// `Codable` so it serializes cleanly; Phase 11 will render it as
/// Suricata-style EVE JSON.
public struct Alert: Codable, Sendable, Equatable {
    public let sid: Int
    public let rev: Int
    public let action: String
    public let message: String?
    public let classtype: String?
    public let priority: Int?
    public let proto: String
    public let sourceAddress: String
    public let sourcePort: UInt16?
    public let destinationAddress: String
    public let destinationPort: UInt16?
    public var transport: String? = nil
    public let timestampSeconds: Double?

    public init(
        sid: Int,
        rev: Int,
        action: String,
        message: String?,
        classtype: String?,
        priority: Int?,
        proto: String,
        sourceAddress: String,
        sourcePort: UInt16?,
        destinationAddress: String,
        destinationPort: UInt16?,
        timestampSeconds: Double?, transport: String? = nil
    ) {
        self.sid = sid
        self.rev = rev
        self.action = action
        self.message = message
        self.classtype = classtype
        self.priority = priority
        self.proto = proto
        self.sourceAddress = sourceAddress
        self.sourcePort = sourcePort
        self.destinationAddress = destinationAddress
        self.destinationPort = destinationPort
        self.timestampSeconds = timestampSeconds
        self.transport = transport
    }

    /// A human-readable one-liner, in the spirit of Suricata's fast.log.
    public var textLine: String {
        let source = endpoint(sourceAddress, sourcePort)
        let destination = endpoint(destinationAddress, destinationPort)
        let category = classtype.map { " [\($0)]" } ?? ""
        return "[\(sid):\(rev)] \(message ?? "(no message)")\(category) "
            + "{\(proto)} \(source) -> \(destination)"
    }

    /// Suricata's `fast.log` line, e.g.
    /// `07/09/2026-12:00:00.000000  [**] [1:2001:1] msg [**] `
    /// `[Classification: Attempted Recon] [Priority: 2] {TCP} a:1 -> b:2`.
    /// `classifications` supplies the category text and default priority
    /// for the rule's classtype; the rule's own priority wins if set.
    public func fastLogLine(classifications: ClassificationConfig = .init()) -> String {
        let entry = classtype.flatMap { classifications[$0] }
        let category = entry?.description ?? classtype ?? "(null)"
        let severity = priority ?? entry?.priority ?? 3
        let source = endpoint(sourceAddress, sourcePort)
        let destination = endpoint(destinationAddress, destinationPort)
        return "\(Self.fastLogTimestamp(timestampSeconds))  [**] [1:\(sid):\(rev)] "
            + "\(message ?? "") [**] [Classification: \(category)] [Priority: \(severity)] "
            + "{\(proto.uppercased())} \(source) -> \(destination)"
    }

    private func endpoint(_ address: String, _ port: UInt16?) -> String {
        port.map { "\(address):\($0)" } ?? address
    }

    /// A Zeek-style `Notice` for this alert, so a signature match can
    /// feed `notice.log` (note `Signature::Sensitive_Signature`, as
    /// Zeek's signature framework does).
    public func asNotice() -> Notice {
        Notice(
            ts: timestampSeconds ?? 0,
            note: "Signature::Sensitive_Signature",
            message: "[\(sid):\(rev)] \(message ?? "")",
            uid: nil,
            sourceAddress: sourceAddress,
            destinationAddress: destinationAddress,
            connection: Notice.Connection(
                originatorAddress: sourceAddress, originatorPort: sourcePort ?? 0,
                responderAddress: destinationAddress, responderPort: destinationPort ?? 0,
                transport: (transport ?? proto).lowercased()),
            subject: "\(sid)"
        )
    }

    /// `fast.log` timestamp: `MM/DD/YYYY-HH:MM:SS.ffffff`.
    private static func fastLogTimestamp(_ epoch: Double?) -> String {
        guard let epoch else { return "" }
        return LogFormatting.fastLogTimestamp(Date(timeIntervalSince1970: epoch))
    }
}
