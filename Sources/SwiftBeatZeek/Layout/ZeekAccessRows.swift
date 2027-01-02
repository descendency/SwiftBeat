import Foundation
import SwiftFlowCore

// The records of logins to networks and servers, and of the management of
// devices, with Zeek's columns.

/// The logins with RADIUS on a connection. Each has one record, from its first
/// request to its result, with the challenges in between.
struct ZeekRADIUS: Sendable {
    private var row: ZeekRow?
    private var start = 0.0
    /// When the latest login with a result ended.
    private var end = -Double.infinity

    /// What has no result when the connection ends.
    var rest: [ZeekRow] {
        guard var row else { return [] }
        row.set("result", "unknown")
        return [row]
    }

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        // Zeek does not log the other kinds.
        guard transaction.facts.contains(where: { $0["kind"]?.hasPrefix("Access-") == true }) else { return [] }
        // A request without an answer is known only later. The login then went on without it.
        if transaction.status == .unanswered, time.start(of: transaction) < end { return [] }
        var out: [ZeekRow] = []
        for facts in transaction.facts {
            guard let kind = facts["kind"] else { continue }
            let moment = facts.time.map(time.unixTime) ?? time.start(of: transaction)
            var row = self.row ?? ZeekLayout.start("radius", transaction, time, facts)
            if self.row == nil { start = moment }
            /// The first value counts.
            func set(_ column: String, _ value: String?) { if row[column] == nil { row.set(column, value) } }
            switch kind {
            case "Access-Request":
                set("username", facts["user"])
                set("mac", facts["station"].map(Self.hardwareAddress))
                set("tunnel_client", facts["tunnel"])
                set("connect_info", facts["connectInfo"])
            case "Access-Challenge":
                set("framed_addr", facts["address"])
                set("reply_msg", facts["message"])
            default:
                row.set("result", kind == "Access-Accept" ? "success" : "failed")
                if moment != start { row.set("ttl", seconds: moment - start) }
                out.append(row)
                (self.row, end) = (nil, moment)
                continue
            }
            self.row = row
        }
        return out
    }

    /// As Zeek writes it. Empty for a station that has no such address.
    private static func hardwareAddress(_ text: String) -> String {
        let digits = text.lowercased().filter { $0.isASCII && $0.isHexDigit }
        guard [12, 16].contains(digits.count) else { return "" }
        return stride(from: 0, to: digits.count, by: 2).map { String(digits.dropFirst($0).prefix(2)) }
            .joined(separator: ":")
    }
}

/// The messages of SNMP on a connection, which have one record together.
struct ZeekSNMP: Sendable {
    private var row: ZeekRow
    private var (first, last) = (Double.infinity, -Double.infinity)
    private var counts = ["get_requests": 0, "get_bulk_requests": 0, "get_responses": 0, "set_requests": 0]
    /// When the community was said.
    private var communityTime = Double.infinity
    private static let columns = [
        "GetRequest": "get_requests", "GetNextRequest": "get_requests", "GetBulkRequest": "get_bulk_requests",
        "Response": "get_responses", "SetRequest": "set_requests",
    ]

    init(_ transaction: Transaction, _ time: CaptureTime) { row = ZeekLayout.start("snmp", transaction, time) }

    mutating func add(_ transaction: Transaction, _ time: CaptureTime) {
        // Requests without an answer come late.
        for facts in transaction.facts {
            let moment = facts.time.map(time.unixTime) ?? time.start(of: transaction)
            if moment < first {
                first = moment
                row.set("version", facts["version"])
            }
            last = max(last, moment)
            // In version 3 it is the user, who can be missing at first.
            if moment < communityTime, let community = facts["community"], !community.isEmpty || facts["version"] != "3" {
                communityTime = moment
                row.set("community", community)
            }
            guard let kind = facts["kind"] else { continue }
            if let column = Self.columns[kind] { counts[column, default: 0] += facts["bindings"].flatMap(Int.init) ?? 0 }
            guard kind == "Response" else { continue }
            if let description = facts["description"] { row.set("display_string", description) }
            // In hundredths of a second.
            if let uptime = facts["uptime"].flatMap(Double.init) { row.set("up_since", seconds: moment - uptime / 100) }
        }
    }

    var finished: ZeekRow {
        var row = row
        row.set("ts", seconds: first)
        row.set("duration", seconds: last - first)
        for (name, count) in counts { row.set(name, count) }
        return row
    }
}

extension ZeekLayout {
    /// More connections than these at once cannot be followed.
    private static let maxOpen = 10_000

    mutating func radius(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let uid = transaction.uid ?? ""
        var out = accesses.count > Self.maxOpen ? accesses.removeAny(but: uid)?.rest ?? [] : []
        out += accesses[uid, default: ZeekRADIUS()].rows(for: transaction, time)
        return out
    }

    mutating func snmp(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let uid = transaction.uid ?? ""
        let evicted = managements.count > Self.maxOpen ? managements.removeAny(but: uid) : nil
        managements[uid, default: ZeekSNMP(transaction, time)].add(transaction, time)
        return evicted.map { [$0.finished] } ?? []
    }

    /// One record for each login. Zeek has one only for the first of a connection.
    static func ntlm(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("ntlm", transaction, time)
        for (column, fact) in [
            ("username", "user"), ("hostname", "workstation"), ("domainname", "domain"),
            ("server_nb_computer_name", "serverComputer"), ("server_dns_computer_name", "serverDNSName"),
            ("server_tree_name", "serverTree"),
        ] {
            row.set(column, transaction.fact(fact))
        }
        // As in Zeek, only if the negotiation around the login says so.
        row.set("success", transaction.fact("isAccepted").map { $0 == "T" })
        return row
    }

    /// Zeek names NTLM before the protocol that carries it, and does not look for it in HTTP.
    static func withNTLMFirst(_ services: [String]) -> [String] {
        guard services.contains("ntlm") else { return services }
        var services = services.filter { $0 != "ntlm" }
        if let carrier = services.firstIndex(where: { $0 == "smb" || $0.hasPrefix("ldap") }) {
            services.insert("ntlm", at: carrier)
        }
        return services
    }
}

extension Dictionary where Key == String {
    fileprivate mutating func removeAny(but key: String) -> Value? {
        keys.first { $0 != key }.flatMap { removeValue(forKey: $0) }
    }
}
