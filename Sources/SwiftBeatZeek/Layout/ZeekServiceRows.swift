import Foundation
import SwiftFlowCore

// The records of infrastructure, databases and directories with Zeek's
// columns. Each transaction says all that they need, in its facts.
extension ZeekLayout {
    /// A record for one message of a transaction.
    static func start(_ log: String, _ transaction: Transaction, _ time: CaptureTime, _ facts: ProtocolFacts) -> ZeekRow {
        var row = start(log, transaction, time)
        if let moment = facts.time { row.set("ts", seconds: time.unixTime(at: moment)) }
        return row
    }

    // MARK: SIP

    /// One record for each answer, as in Zeek, so a call that rings has more
    /// than one. Each has what was said so far.
    static func sip(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        var row = start("sip", transaction, time)
        // Zeek's counter stays at 0.
        row.set("trans_depth", 0)
        (row["request_path"], row["response_path"]) = (.list([]), .list([]))
        var paths: [Bool: [String]] = [:]
        var rows: [ZeekRow] = []
        var hasAnswer = false
        for facts in transaction.facts {
            func text(_ name: String, _ fact: String) { if let value = facts[fact] { row.set(name, value) } }
            let side = facts["code"] == nil ? "request" : "response"
            text("\(side)_to", "to")
            if let from = facts["from"] { row.set("\(side)_from", cut(from, at: "tag=")) }
            paths[facts["code"] == nil, default: []] += facts.all("via").map { cut($0, at: "branch") }
            row.set("\(side)_path", list: paths[facts["code"] == nil] ?? [])
            row.set("\(side)_body_len", facts["contentLength"].flatMap(Int.init))
            guard let code = facts["code"] else {
                // A request that is sent again says nothing new.
                paths[true] = facts.all("via").map { cut($0, at: "branch") }
                row.set("request_path", list: paths[true] ?? [])
                text("method", "method")
                text("uri", "uri")
                text("date", "date")
                text("reply_to", "replyTo")
                text("call_id", "callID")
                text("seq", "sequence")
                text("subject", "subject")
                text("user_agent", "userAgent")
                continue
            }
            row.set("status_code", Int(code))
            text("status_msg", "reason")
            text("warning", "warning")
            text("content_type", "contentType")
            rows.append(row)
            hasAnswer = true
        }
        return hasAnswer ? rows : [row]
    }

    /// The part of a header before a parameter, such as `;tag=`.
    private static func cut(_ value: String, at parameter: String) -> String {
        guard
            let end = value.range(of: "; ?\(parameter)", options: .regularExpression)
        else { return value }
        return String(value[..<end.lowerBound])
    }

    // MARK: NTP

    /// One record for each packet, in the log of its kind.
    static func ntp(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        transaction.facts.compactMap { facts in
            func number(_ name: String) -> Int? { facts[name].flatMap(Int.init) }
            func seconds(_ name: String) -> Double? { facts[name].flatMap(Double.init) }
            func flag(_ name: String) -> Bool? { facts[name].map { $0 == "T" } }
            switch facts["kind"] {
            case "time":
                var row = start("ntp", transaction, time, facts)
                for name in ["version", "mode", "stratum"] { row.set(name, number(name)) }
                row.set("poll", seconds: seconds("poll"))
                row.set("precision", seconds: seconds("precision"))
                row.set("root_delay", seconds: seconds("rootDelay"))
                row.set("root_disp", seconds: seconds("rootDispersion"))
                row.set("ref_id", reference(facts))
                for (name, fact) in [
                    ("ref_time", "referenceTime"), ("org_time", "originTime"), ("rec_time", "receiveTime"),
                    ("xmt_time", "transmitTime"),
                ] { row.set(name, seconds: seconds(fact) ?? 0) }
                row.set("num_exts", number("extensions") ?? 0)
                return row
            case "control":
                var row = start("ntp_control", transaction, time, facts)
                row.set("mode", 6)
                for (name, fact) in [
                    ("version", "version"), ("op_code", "operation"), ("sequence", "sequence"), ("status", "status"),
                    ("association_id", "association"), ("key_id", "key"),
                ] { row.set(name, number(fact)) }
                row.set("resp_bit", flag("isResponse"))
                row.set("err_bit", flag("isError"))
                row.set("more_bit", flag("hasMore"))
                row.set("data", facts["data"])
                row.set("crypto_checksum", facts["digest"])
                return row
            case "private":
                var row = start("ntp_private", transaction, time, facts)
                row.set("mode", 7)
                for (name, fact) in [
                    ("version", "version"), ("req_code", "request"), ("sequence", "sequence"),
                    ("implementation", "implementation"), ("err", "error"),
                ] { row.set(name, number(fact)) }
                row.set("auth_bit", flag("isAuthenticated"))
                row.set("data", facts["data"])
                return row
            default: return nil
            }
        }
    }

    /// The name of a clock, or why the server does not answer, has four bytes
    /// with the zeros behind it. Other servers have the address of theirs.
    private static func reference(_ facts: ProtocolFacts) -> String? {
        guard facts["stratum"] == "0" || facts["stratum"] == "1", let number = facts["referenceNumber"].flatMap(UInt32.init)
        else { return facts["reference"] }
        let bytes = (0..<4).map { UInt8(truncatingIfNeeded: number >> (24 - 8 * $0)) }
        return String(bytes: bytes, encoding: .utf8) ?? facts["reference"]
    }

    // MARK: Modbus, syslog and WebSocket

    /// One record for the question and one for the answer.
    static func modbus(_ transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        transaction.facts.map { facts in
            var row = start("modbus", transaction, time, facts)
            row.set("tid", facts["transaction"].flatMap(Int.init))
            row.set("unit", facts["unit"].flatMap(Int.init))
            if let code = facts["function"].flatMap(Int.init) {
                let name = ZeekNames.modbusFunction[code & 0x7F]
                row.set("func", name.map { code < 0x80 ? $0 : $0 + "_EXCEPTION" } ?? "unknown-\(code)")
            }
            row.set("pdu_type", facts.isFromClient ? "REQ" : "RESP")
            if let code = facts["exception"].flatMap(Int.init) {
                row.set("exception", ZeekNames.modbusException[code] ?? "unknown-\(code)")
            }
            return row
        }
    }

    static func syslog(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("syslog", transaction, time)
        row.set("proto", transport(transaction.transport))
        row.set("facility", transaction.bufferText(.syslogFacility)?.uppercased() ?? "UNSPECIFIED")
        row.set("severity", transaction.bufferText(.syslogSeverity)?.uppercased() ?? "UNSPECIFIED")
        row.set("message", transaction.fact("message") ?? transaction.bufferText(.syslogMessage))
        return row
    }

    static func websocket(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("websocket", transaction, time)
        let facts = transaction.facts.first ?? ProtocolFacts()
        row.set("host", facts["host"])
        row.set("uri", facts["uri"])
        row.set("user_agent", facts["userAgent"])
        row.set("subprotocol", facts["protocol"])
        row.set("client_protocols", list: facts.all("clientProtocol"))
        row.set("server_extensions", list: facts.all("serverExtension"))
        row.set("client_extensions", list: facts.all("clientExtension"))
        return row
    }

    // MARK: Kerberos and LDAP

    /// `nil` for the errors that Zeek leaves out: each login starts with one.
    static func kerberos(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow? {
        let facts = transaction.facts.first ?? ProtocolFacts()
        if facts["errorText"] == "NEEDED_PREAUTH" { return nil }
        var row = start("kerberos", transaction, time)
        let type = facts["type"]
        row.set("request_type", type)
        let (name, realm) = (facts["client"] ?? facts["answeredClient"], facts["realm"] ?? facts["answeredRealm"])
        // The request for a ticket does not name the client, but the answer does.
        let isTicketRequest = type == "TGS"
        if isTicketRequest {
            if facts["answeredClient"] != nil || facts["answeredRealm"] != nil {
                let prefix = facts["answeredClient"].map { $0 + "/" }
                row.set("client", (prefix ?? (facts["error"] == nil ? "/" : "")) + (facts["answeredRealm"] ?? ""))
            }
        } else if name != nil || realm != nil {
            row.set("client", "\(name ?? "")/\(realm ?? "")")
        }
        row.set("service", facts["answeredService"] ?? facts["service"])
        if let code = facts["error"].flatMap(Int.init) {
            row.set("success", false)
            row.set("error_msg", facts["errorText"] ?? ZeekNames.kerberosError[code])
        } else if transaction.latency != nil {
            row.set("success", true)
        }
        row.set("till", seconds: facts["until"].flatMap(generalizedTime))
        if let code = facts["cipher"].flatMap(Int.init) {
            row.set("cipher", ZeekNames.kerberosCipher[code] ?? "unknown-\(code)")
        }
        row.set("forwardable", facts["isForwardable"].map { $0 == "T" })
        row.set("renewable", facts["isRenewable"].map { $0 == "T" })
        return row
    }

    /// The Unix time of `20370913024805Z`.
    static func generalizedTime(_ text: String) -> Double? {
        let digits = text.utf8.prefix(14).compactMap { $0 >= 48 && $0 < 58 ? Int($0 - 48) : nil }
        guard digits.count == 14 else { return nil }
        func number(_ range: Range<Int>) -> Int { digits[range].reduce(0) { $0 * 10 + $1 } }
        var (year, month) = (number(0..<4), number(4..<6))
        guard (1...12).contains(month) else { return nil }
        // Counts from March, so that the leap day is the last of a year.
        if month < 3 { (year, month) = (year - 1, month + 12) }
        let days = 365 * year + year / 4 - year / 100 + year / 400 + (153 * (month - 3) + 2) / 5 + number(6..<8) - 719_469
        return Double(days * 86_400 + number(8..<10) * 3600 + number(10..<12) * 60 + number(12..<14))
    }

    /// Searches have their own log.
    static func ldap(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        let operation = transaction.bufferText(.ldapOperation) ?? ""
        let facts = transaction.facts.first ?? ProtocolFacts()
        let isSearch = operation == "SEARCH"
        var row = start(isSearch ? "ldap_search" : "ldap", transaction, time)
        row.set("message_id", facts["message"].flatMap(Int.init))
        if let code = facts["result"].flatMap(Int.init) { row.set("result", ZeekNames.ldapResult[code] ?? "unknown-\(code)") }
        row.set("diagnostic_message", facts["diagnostic"])
        func given(_ name: String) -> String? { facts[name].flatMap { $0.isEmpty ? nil : $0 } }
        if isSearch {
            let scope = facts["scope"].flatMap(Int.init)
            row.set("scope", scope.map { [0: "base", 1: "single", 2: "tree"][$0] ?? "searchscope-\($0)" })
            let aliases = facts["aliases"].flatMap(Int.init)
            row.set("deref_aliases", aliases.map { [0: "never", 1: "searching", 2: "finding", 3: "always"][$0] ?? "derefaliases-\($0)" })
            row.set("base_object", given("base"))
            row.set("result_count", facts["entries"].flatMap(Int.init) ?? 0)
            row.set("filter", facts["filter"])
            return row
        }
        row.set("version", facts["version"].flatMap(Int.init))
        row.set("object", given("object"))
        switch (operation, facts["login"]) {
        case ("BIND", "simple"?):
            row.set("opcode", "bind simple")
            if facts["hasPassword"] != nil { row.set("argument", "REDACTED") }
        case ("BIND", "sasl"?):
            row.set("opcode", "bind SASL")
            row.set("argument", given("mechanism"))
        case ("BIND", let kind?):
            // The logins that Microsoft added.
            row.set("opcode", ["9": "sicily_package_discovery", "10": "sicily_negotiate", "11": "sicily_response"][kind] ?? kind)
            if kind == "10" || kind == "11" { row.set("argument", "NTLMSSP") }
        case ("EXTENDED", _), ("STARTTLS", _):
            row.set("opcode", "extended")
            let names = ["1.3.6.1.4.1.1466.20037": "StartTLS", "1.3.6.1.4.1.4203.1.11.3": "whoami"]
            row.set("object", given("object").map { id in names[id].map { "\(id) (\($0))" } ?? id })
        case ("MODIFY_DN", _): row.set("opcode", "modify")
        default: row.set("opcode", operation.lowercased())
        }
        return row
    }

    // MARK: Databases

    static func mysql(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("mysql", transaction, time)
        let facts = transaction.facts.first ?? ProtocolFacts()
        if let code = facts["command"].flatMap(Int.init) {
            row.set("cmd", ZeekNames.mysqlCommand[code] ?? "unknown-\(code)")
        } else {
            row.set("cmd", "login")
        }
        row.set("arg", facts["argument"] ?? "")
        if let error = facts["error"] {
            row.set("success", false)
            row.set("response", error)
        } else if transaction.latency != nil {
            row.set("success", true)
            // Zeek does not count the rows of an answer, only those that changed.
            row.set("rows", facts["affectedRows"].flatMap(Int.init) ?? 0)
        }
        return row
    }

    static func postgresql(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("postgresql", transaction, time)
        let facts = transaction.facts.first ?? ProtocolFacts()
        row.set("user", transaction.bufferText(.dbUser))
        row.set("database", transaction.bufferText(.dbName))
        row.set("application_name", facts["applicationName"])
        row.set("frontend", facts["frontend"])
        row.set("frontend_arg", facts["argument"])
        row.set("backend", facts["backend"])
        row.set("backend_arg", facts["answer"])
        row.set("success", facts["frontend"] == "terminate" || transaction.status == .unanswered ? nil : transaction.status == .ok)
        row.set("rows", transaction.status == .error ? nil : facts["rows"].flatMap(Int.init))
        return row
    }

    static func redis(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow? {
        let facts = transaction.facts.first ?? ProtocolFacts()
        let words = facts.all("argument")
        // Without a command it is a message that the server sent by itself.
        guard let name = words.first else { return nil }
        var row = start("redis", transaction, time)
        row.set("cmd.name", name)
        let known = name.lowercased()
        func word(_ index: Int) -> String? { words.count > index ? words[index] : nil }
        if redisKeys.contains(known) { row.set("cmd.key", word(1)) }
        if redisValues.contains(known) { row.set("cmd.value", word(2)) }
        if known == "bitop" { row.set("cmd.key", word(2)) }
        if known == "blmpop" { row.set("cmd.key", word(3)) }
        if transaction.latency != nil { row.set("success", transaction.status != .error) }
        row.set("reply.value", facts["reply"])
        return row
    }
    /// The commands whose first argument is a key, and those with a value behind it.
    private static let redisValues: Set<String> = [
        "set", "append", "decrby", "expire", "expireat", "getbit", "getset", "hdel", "hget", "incrby", "move", "mset",
        "rename",
    ]
    private static let redisKeys: Set<String> = redisValues.union([
        "keys", "bitcount", "bitfield", "bitfield_ro", "bitpos", "blpop", "brpop", "copy", "decr", "del", "dump",
        "exists", "expiretime", "get", "getdel", "getex", "getrange", "hset", "incr", "mget", "persist", "strlen",
        "ttl", "type",
    ])
}

extension CaptureTime {
    /// The Unix time of a moment of the same capture.
    func unixTime(at moment: Duration) -> Double {
        wallClock.timeIntervalSince1970 - seconds(offset - moment)
    }
}
