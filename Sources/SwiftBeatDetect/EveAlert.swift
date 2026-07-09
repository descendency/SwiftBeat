import Foundation

/// An alert rendered in Suricata's EVE JSON `alert` event shape, so the
/// stream drops straight into existing tooling (eve.json consumers,
/// Kibana, `jq` pipelines).
///
/// Field names follow Suricata (`src_ip`, `dest_port`, `signature_id`,
/// …) via `CodingKeys`. We carry a single `proto`, uppercased; Suricata
/// additionally splits out `app_proto`, which we don't yet track.
public struct EveAlert: Codable, Sendable, Equatable {
    public struct Signature: Codable, Sendable, Equatable {
        public let action: String
        public let signatureID: Int
        public let rev: Int
        public let signature: String?
        public let category: String?
        public let severity: Int

        enum CodingKeys: String, CodingKey {
            case action
            case signatureID = "signature_id"
            case rev, signature, category, severity
        }
    }

    public let timestamp: String
    public let eventType: String
    public let proto: String
    public let sourceIP: String
    public let sourcePort: UInt16?
    public let destinationIP: String
    public let destinationPort: UInt16?
    public let alert: Signature

    enum CodingKeys: String, CodingKey {
        case timestamp
        case eventType = "event_type"
        case proto
        case sourceIP = "src_ip"
        case sourcePort = "src_port"
        case destinationIP = "dest_ip"
        case destinationPort = "dest_port"
        case alert
    }

    public init(from alert: Alert, classifications: ClassificationConfig = .init()) {
        self.timestamp = Self.timestamp(alert.timestampSeconds)
        self.eventType = "alert"
        self.proto = alert.proto.uppercased()
        self.sourceIP = alert.sourceAddress
        self.sourcePort = alert.sourcePort
        self.destinationIP = alert.destinationAddress
        self.destinationPort = alert.destinationPort
        // classification.config supplies the category text and a default
        // priority; the rule's own priority wins when it set one.
        let entry = alert.classtype.flatMap { classifications[$0] }
        self.alert = Signature(
            action: Self.action(alert.action),
            signatureID: alert.sid,
            rev: alert.rev,
            signature: alert.message,
            category: entry?.description ?? alert.classtype,
            // Suricata severity defaults to 3 when nothing sets it.
            severity: alert.priority ?? entry?.priority ?? 3
        )
    }

    private static func action(_ action: String) -> String {
        switch action {
        case "drop", "reject": "blocked"
        default: "allowed"
        }
    }

    /// Suricata-style timestamp: `2026-07-07T12:00:00.000000-0400`.
    private static func timestamp(_ epoch: Double?) -> String {
        guard let epoch else { return "" }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ"
        return formatter.string(from: Date(timeIntervalSince1970: epoch))
    }
}
