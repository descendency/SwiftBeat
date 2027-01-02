import Foundation
import SwiftFlowCore

// The records of MQTT, RFB and IRC with Zeek's columns.
extension ZeekLayout {
    // MARK: MQTT

    /// Zeek logs so many bytes of a message.
    private static let maxPayload = 100

    static func mqtt(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        guard let facts = transaction.facts.first, let kind = facts["kind"] else { return [] }
        switch kind {
        case "connect":
            // Without an answer there is no record.
            guard let code = facts["returnCode"] else { return [] }
            var row = start("mqtt_connect", transaction, time)
            let version = facts["version"] ?? ""
            row.set("proto_name", facts["protocol"])
            row.set("proto_version", ZeekNames.mqttVersion[version] ?? "unknown-version-\(version)")
            row.set("client_id", facts["clientID"])
            row.set("connect_status", ZeekNames.mqttReturnCode[code] ?? "unknown-return-code-\(code)")
            if let topic = facts["willTopic"] {
                row.set("will_topic", topic)
                row.set("will_payload", bytes: transaction.buffers[.mqttPayload] ?? [])
            }
            return [row]
        case "publish":
            var row = start("mqtt_publish", transaction, time)
            row.set("from_client", facts.isFromClient)
            row.set("retain", facts["retain"] == "T")
            row.set("qos", ZeekNames.mqttQuality[facts["qos"] ?? ""])
            row.set("status", transaction.status == .unanswered ? "incomplete_qos" : "ok")
            row.set("topic", facts["topic"])
            row.set("payload", bytes: Array((transaction.buffers[.mqttPayload] ?? []).prefix(maxPayload)))
            row.set("payload_len", facts["size"].flatMap(Int.init))
            return [row]
        default:
            let isSubscription = kind == "subscribe"
            var row = start("mqtt_subscribe", transaction, time)
            row.set("action", isSubscription ? "MQTT::SUBSCRIBE" : "MQTT::UNSUBSCRIBE")
            row["topics"] = .list(facts.all("topic"))
            if isSubscription {
                row["qos_levels"] = .counts(facts.all("qos").compactMap(Int.init))
                row.set("granted_qos_level", facts["granted"].flatMap(Int.init))
            }
            row.set("ack", transaction.status != .unanswered)
            return [row]
        }
    }

    // MARK: RFB

    static func rfb(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        let facts = transaction.facts.first ?? ProtocolFacts()
        var row = start("rfb", transaction, time)
        for side in ["client", "server"] {
            let parts = (facts["\(side)Version"] ?? "").split(separator: ".").map(String.init)
            guard parts.count == 2 else { continue }
            row.set("\(side)_major_version", parts[0])
            row.set("\(side)_minor_version", parts[1])
        }
        row.set("authentication_method", facts["security"].map { ZeekNames.rfbSecurity[$0] ?? "RealVNC" })
        row.set("auth", facts["auth"].map { $0 == "T" })
        row.set("share_flag", facts["share"].map { $0 == "T" })
        if let width = facts["width"].flatMap(Int.init), let height = facts["height"].flatMap(Int.init) {
            row.set("desktop_name", bytes: transaction.buffers[.rfbDesktop] ?? [])
            row.set("width", width)
            row.set("height", height)
        }
        return row
    }
}

/// What a client of IRC has said so far. A file that another client sends has a
/// record with that, so it is kept until the end of the connection.
struct ZeekIRC: Sendable {
    /// The last record of the connection, and its predecessors, since a file is
    /// reported when it has arrived.
    private var states: [(time: Duration, row: ZeekRow)] = []
    private static let maxStates = 16

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        guard let facts = transaction.facts.first, let command = facts["command"] else { return [] }
        var row = ZeekLayout.start("irc", transaction, time)
        row.set("nick", facts["nick"])
        row.set("user", facts["user"])
        row["value"] = states.last?.row["value"]
        row["addl"] = states.last?.row["addl"]
        switch command {
        case "USER":
            let parameters = facts.all("parameter")
            row.set("value", facts["value"])
            let words = parameters.dropFirst(2).joined(separator: " ").split(separator: " ")
            // Zeek takes the spaces out of the name, and puts one at its end.
            let name = (words.first ?? "") + words.dropFirst().map { $0 + " " }.joined()
            row.set("addl", (parameters.prefix(2) + [String(name)]).joined(separator: " "))
        case "JOIN":
            row.set("value", facts["value"])
            row.set("addl", facts["hasKey"] == "T" ? " with channel key: '<hidden>'" : "")
        case "NICK": row.set("value", facts["value"])
        default:
            add(transaction.start, row)
            return []
        }
        row.set("command", command)
        add(transaction.start, row)
        return [row]
    }

    private mutating func add(_ time: Duration, _ row: ZeekRow) {
        if states.count == Self.maxStates { states.removeFirst() }
        states.append((time, row))
    }

    /// The record of a file, which another connection had.
    func file(_ transaction: Transaction) -> [ZeekRow] {
        guard let file = transaction.files.first,
            var row = states.last(where: { $0.time <= transaction.start })?.row ?? states.last?.row
        else { return [] }
        row.set("command", "DCC")
        row.set("dcc_file_name", file.name)
        row.set("dcc_file_size", transaction.fact("size").flatMap(Int.init))
        row.set("dcc_mime_type", file.mimeType)
        row.set("fuid", file.fuid)
        return [row]
    }
}
