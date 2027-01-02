import Foundation
import SwiftFlowCore

// The logs of Zeek with one record for what takes several commands: a mail
// message, a file moved with FTP, or the address that DHCP hands out.

/// What SMTP said so far about the next message of a connection.
struct ZeekMail: Sendable {
    private var row: ZeekRow?
    private var depth = 1
    private var helo: String?
    private var recipients: [String] = []
    private var hasActivity = false
    private var isEncrypted = false
    /// Zeek takes no more names than these from one message.
    private static let maxNames = 100
    private static let maxPath = 100

    private mutating func write() -> [ZeekRow] {
        defer { (row, recipients, hasActivity) = (nil, [], false) }
        guard var row, hasActivity else { return [] }
        row.set("rcptto", list: recipients)
        row.set("tls", isEncrypted)
        if row["fuids"] == nil { row["fuids"] = .list([]) }
        return [row]
    }

    /// The record of a message that the connection did not complete.
    mutating func finish() -> [ZeekRow] { write() }

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let query = transaction.query ?? ""
        let verb = query.prefix { $0 != " " }.uppercased()
        let argument = query.dropFirst(verb.count + 1)
        var out: [ZeekRow] = []
        if verb == "MAIL" { out += write() }
        if row == nil {
            var new = ZeekLayout.start("smtp", transaction, time)
            new.set("trans_depth", depth)
            new.set("path", list: [transaction.server.address.description, transaction.client.address.description])
            row = new
        }
        switch verb {
        case "HELO", "EHLO": helo = argument.isEmpty ? nil : String(argument)
        case "MAIL":
            row?.set("mailfrom", Self.address(argument))
            hasActivity = true
        case "RCPT":
            if let name = Self.address(argument), !recipients.contains(name), recipients.count < Self.maxNames {
                recipients.append(name)
            }
            hasActivity = true
        case "STARTTLS" where transaction.status == .ok: (isEncrypted, hasActivity) = (true, true)
        default: break
        }
        row?.set("helo", helo)
        if let response = transaction.response { row?.set("last_reply", response) }
        if let facts = transaction.facts.first { setHeaders(facts) }
        let files = transaction.files.map(\.fuid)
        if !files.isEmpty { row?.set("fuids", list: files) }
        let isLast = verb == "DATA_END" || verb == "BDAT" && argument.uppercased().hasSuffix("LAST")
        if isLast, transaction.latency != nil {
            out += write()
            depth += 1
        }
        return out
    }

    private mutating func setHeaders(_ facts: ProtocolFacts) {
        for (name, fact) in [
            ("date", "date"), ("from", "from"), ("reply_to", "replyTo"), ("msg_id", "messageID"),
            ("in_reply_to", "inReplyTo"), ("subject", "subject"), ("user_agent", "userAgent"),
        ] { if let value = facts.all(fact).last { row?.set(name, value) } }
        for name in ["to", "cc"] {
            var names: [String] = []
            for value in facts.all(name).flatMap(Self.split) where !names.contains(value) && names.count < Self.maxNames {
                names.append(value)
            }
            row?.set(name, list: names)
        }
        row?.set("x_originating_ip", facts["originatingAddress"].flatMap { Self.addresses(in: $0).first })
        let received = facts.all("received")
        row?.set("first_received", received.last)
        row?.set("second_received", received.dropLast().last)
        guard case .list(var path)? = row?["path"] else { return }
        for line in received where path.count < Self.maxPath {
            let hosts = Self.addresses(in: line)
            guard let host = hosts.count > 1 ? hosts[1] : hosts.first, path.last != host else { continue }
            path.append(host)
        }
        row?.set("path", list: path)
    }

    /// The address in `FROM:<ann@example.com> SIZE=100`.
    private static func address(_ text: Substring) -> String? {
        guard let colon = text.firstIndex(of: ":") else { return nil }
        let rest = text[text.index(after: colon)...].drop { $0 == " " }
        let name = rest.hasPrefix("<") ? rest.dropFirst().prefix { $0 != ">" } : rest.prefix { $0 != " " }
        return name.isEmpty ? nil : String(name)
    }

    /// Splits a list of addresses at the commas that are not in quotes.
    static func split(_ text: String) -> [String] {
        var (parts, isQuoted): ([String], Bool) = ([""], false)
        for character in text {
            if character == "\"" { isQuoted.toggle() }
            if character == ",", !isQuoted { parts.append("") } else { parts[parts.count - 1].append(character) }
        }
        return parts.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    /// The IP addresses in a text that stand alone or in brackets.
    static func addresses(in text: String) -> [String] {
        text.replacingOccurrences(of: "IPv6:", with: " ").split { !($0.isHexDigit || $0 == "." || $0 == ":") }.compactMap { word in
            guard word.utf8.contains(0x2E) || word.utf8.filter({ $0 == 0x3A }).count > 1 else { return nil }
            return IPAddress(String(word))?.description
        }
    }
}

/// An FTP control connection.
struct ZeekFTP: Sendable {
    private var user: String?
    private var password: String?
    private var directory = "."
    /// A record that waits for the file of the command.
    private var held: ZeekRow?
    private var files: [FileObject] = []
    private var last: ZeekRow?
    private var hasRecord = false

    private static let logged: Set<String> = [
        "APPE", "DELE", "RETR", "STOR", "STOU", "ACCT", "PORT", "PASV", "EPRT", "EPSV",
    ]
    private static let transfers: Set<String> = ["RETR", "STOR", "STOU", "APPE"]
    private static let withPath: Set<String> = [
        "APPE", "CWD", "DELE", "MKD", "RETR", "RMD", "RNFR", "RNTO", "STOR", "STOU", "REST", "SIZE", "MDTM",
    ]

    /// A data connection ended.
    mutating func add(_ transaction: Transaction) -> [ZeekRow] {
        guard held != nil else {
            files = transaction.files
            return []
        }
        files = transaction.files
        return release()
    }

    private mutating func release() -> [ZeekRow] {
        defer { (held, files) = (nil, []) }
        guard var row = held else { return [] }
        row.set("mime_type", files.first?.mimeType)
        row.set("fuid", files.first?.fuid)
        return [row]
    }

    /// Zeek writes one record even if nothing that it logs happened.
    mutating func finish() -> [ZeekRow] {
        if held != nil { return release() }
        guard !hasRecord, user != nil, let last else { return [] }
        return [last]
    }

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        var out = release0()
        let facts = transaction.facts.first ?? ProtocolFacts()
        guard let verb = facts["command"]?.uppercased() else { return out }
        let argument = facts["argument"] ?? ""
        let code = facts["code"].flatMap(Int.init)
        if verb == "USER" { user = argument }
        if verb == "PASS" { password = facts["argument"] ?? "<hidden>" }
        var row = ZeekLayout.start("ftp", transaction, time)
        row.set("user", user ?? "<unknown>")
        row.set("password", password)
        row.set("command", verb)
        row.set("reply_code", code)
        row.set("reply_msg", facts["reply"])
        if Self.withPath.contains(verb) {
            let server = transaction.server.address
            let host = server.description.contains(":") ? "[\(server)]" : server.description
            let path = Self.path(directory, argument)
            row.set("arg", "ftp://\(host)\(path.hasPrefix("/") ? "" : "/")\(path)")
        } else if verb != "PASS" || facts["argument"] != nil {
            row.set("arg", argument.isEmpty ? nil : argument)
        } else {
            row.set("arg", "<hidden>")
        }
        if verb == "RETR", let text = facts["preliminaryReply"] { row.set("file_size", Self.size(in: text)) }
        if verb == "SIZE", code == 213, let text = facts["reply"] { row.set("file_size", Self.size(in: text)) }
        setDataChannel(of: transaction, verb, in: &row)
        switch (verb, code) {
        case ("CWD", 250): directory = Self.path(directory, argument)
        case ("CDUP", 200), ("CDUP", 250): directory = Self.path(directory, "..")
        case ("PWD", 257), ("XPWD", 257):
            if let reply = facts["reply"], let start = reply.firstIndex(of: "/") {
                directory = String(reply[start...].prefix { $0 != "\"" && $0 != " " })
            }
        default: break
        }
        last = row
        guard Self.logged.contains(verb) else {
            files = []
            return out
        }
        hasRecord = true
        if Self.transfers.contains(verb), transaction.status == .ok {
            held = row
            if !files.isEmpty { out += release() }
        } else {
            files = []
            out.append(row)
        }
        return out
    }

    /// The record that waited, without a file, since the next command came.
    private mutating func release0() -> [ZeekRow] { held == nil ? [] : release() }

    private func setDataChannel(of transaction: Transaction, _ verb: String, in row: inout ZeekRow) {
        let isPassive = verb == "PASV" || verb == "EPSV"
        guard isPassive || verb == "PORT" || verb == "EPRT", transaction.status == .ok,
            let text = transaction.bufferText(.ftpDataEndpoint), let colon = text.lastIndex(of: ":"),
            let port = Int(text[text.index(after: colon)...])
        else { return }
        let connects = isPassive ? transaction.client : transaction.server
        row.set("data_channel.passive", isPassive)
        row.set("data_channel.orig_h", connects.address.description)
        row.set("data_channel.resp_h", text[..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]")))
        row.set("data_channel.resp_p", port)
    }

    /// The bytes in `Opening BINARY mode data connection for a (123 bytes).`
    private static func size(in text: String) -> Int? {
        if let end = text.range(of: " bytes") ?? text.range(of: " octets") {
            let digits = text[..<end.lowerBound].reversed().prefix { $0.isASCII && $0.isNumber }
            if !digits.isEmpty { return Int(String(digits.reversed())) }
        }
        return text.split { !($0.isASCII && $0.isNumber) }.first.flatMap { Int($0) }
    }

    /// A path behind a directory, without `a/..` and `//`.
    static func path(_ directory: String, _ name: String) -> String {
        let whole = name.hasPrefix("/") || directory.isEmpty ? name : directory + "/" + name
        var parts: [Substring] = []
        for part in whole.split(separator: "/") {
            if part == "..", let last = parts.last, last != "..", last != "." {
                parts.removeLast()
            } else if part == ".", !parts.isEmpty || whole.hasPrefix("/") {
                continue
            } else {
                parts.append(part)
            }
        }
        return (whole.hasPrefix("/") ? "/" : "") + parts.joined(separator: "/")
    }
}

/// Puts the messages of DHCP with the same number together.
struct ZeekDHCP: Sendable {
    private struct Message: Sendable {
        let seconds: Double
        let facts: ProtocolFacts
        let uid: String?
    }
    private var messages: [String: [Message]] = [:]
    /// When each number had its last message.
    private var order: [String] = []
    /// As in Zeek: no message for 5 seconds, or 30 seconds in all.
    private static let (silence, longest) = (5.0, 30.0)
    private static let maxNumbers = 10_000

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        for facts in transaction.facts {
            guard let number = facts["transaction"] else { continue }
            if messages[number] == nil { order.append(number) }
            messages[number, default: []].append(
                Message(
                    seconds: facts.time.map(time.unixTime(at:)) ?? time.start(of: transaction), facts: facts,
                    uid: facts["uid"] ?? transaction.uid))
        }
        return order.count > Self.maxNumbers ? finish() : []
    }

    /// The records of what is over by now.
    mutating func rows(at now: Double) -> [ZeekRow] {
        guard !order.isEmpty else { return [] }
        let over = order.filter { number in
            let times = messages[number]!.lazy.map(\.seconds)
            return now - times.max()! > Self.silence || now - times.min()! > Self.longest
        }
        guard !over.isEmpty else { return [] }
        order.removeAll(where: Set(over).contains)
        return over.flatMap { rows(messages.removeValue(forKey: $0)!) }
    }

    mutating func finish() -> [ZeekRow] {
        defer { (messages, order) = ([:], []) }
        return order.flatMap { rows(messages[$0]!) }
    }

    private func rows(_ messages: [Message]) -> [ZeekRow] {
        var groups: [[Message]] = []
        for message in messages.sorted(by: { $0.seconds < $1.seconds }) {
            if let group = groups.last, message.seconds - group.last!.seconds <= Self.silence,
                message.seconds - group[0].seconds <= Self.longest
            {
                groups[groups.count - 1].append(message)
            } else {
                groups.append([message])
            }
        }
        return groups.map(row)
    }

    private func row(_ messages: [Message]) -> ZeekRow {
        var row = ZeekRow(log: "dhcp")
        let start = messages[0].seconds
        var uids: [String] = []
        for uid in messages.compactMap(\.uid) where !uids.contains(uid) { uids.append(uid) }
        row.set("ts", seconds: start)
        row["uids"] = .list(uids)
        row.set("msg_types", list: messages.compactMap { $0.facts["type"] })
        row.set("duration", seconds: messages.last!.seconds - start)
        var hardware: String?
        for message in messages {
            let facts = message.facts
            func given(_ name: String) -> String? { facts[name].flatMap { $0.isEmpty || $0 == "0.0.0.0" ? nil : $0 } }
            func set(_ column: String, _ fact: String) { if let value = given(fact) { row.set(column, value) } }
            if facts.isFromClient {
                if let source = given("source"), source != "255.255.255.255" { row.set("client_addr", source) }
                set("host_name", "hostName")
                set("client_fqdn", "fqdn")
                set("requested_addr", "requestedAddress")
                set("client_message", "message")
                set("mac", "identifier")
                hardware = given("hardware") ?? hardware
            } else {
                set("server_message", "message")
                set("domain", "domain")
                if row["mac"] == nil { set("mac", "hardware") }
                if given("address") != nil {
                    set("server_addr", "source")
                    set("assigned_addr", "address")
                    if let seconds = facts["leaseTime"].flatMap(Double.init) { row.set("lease_time", seconds: seconds) }
                }
                if row["client_addr"] == nil { row["client_addr"] = row["assigned_addr"] }
            }
        }
        if row["mac"] == nil { row.set("mac", hardware) }
        return row
    }
}
