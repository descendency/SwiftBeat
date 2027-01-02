import Foundation
import SwiftBeatZeek

/// A named, self-describing event: what happened, when, and a dynamic
/// record of fields addressed by name. This is the surface policies (and
/// later, scripts) subscribe to — `http_request`, `dns_request`,
/// `ssl_established`, `smb_request`, `login_attempt`,
/// `connection_state_remove` — rather than the coarse
/// three-case bus event.
public struct PolicyEvent: Sendable, Equatable {
    public let name: String
    public let ts: Double
    public var fields: [String: PolicyValue]

    public init(name: String, ts: Double, fields: [String: PolicyValue]) {
        self.name = name
        self.ts = ts
        self.fields = fields
    }

    public subscript(_ key: String) -> PolicyValue? { fields[key] }

    public func string(_ key: String) -> String? { fields[key]?.stringValue }
    public func int(_ key: String) -> Int? { fields[key]?.intValue }

    /// The connection of the event, for notices.
    var connection: Notice.Connection? {
        guard let client = string("id.orig_h"), let server = string("id.resp_h") else { return nil }
        func port(_ name: String) -> UInt16 { int(name).flatMap(UInt16.init(exactly:)) ?? 0 }
        return .init(
            originatorAddress: client, originatorPort: port("id.orig_p"), responderAddress: server,
            responderPort: port("id.resp_p"), transport: string("proto")?.lowercased())
    }

    /// True when a field is present and not `unset`.
    public func isSet(_ key: String) -> Bool {
        guard let value = fields[key], !value.isUnset else { return false }
        return true
    }

    public var uid: String? { string("uid") }
}

/// A reified effect a handler asks the engine to perform. Handlers never
/// do I/O themselves; they return actions, so the same handler works
/// whether it came from Swift or (later) from an interpreter.
public enum Action: Sendable, Equatable {
    case notice(Notice)
    case log(stream: String, fields: [String: PolicyValue])
}

extension PolicyEvent {
    /// Normalizes a coarse bus event into zero or more semantic policy
    /// events. Raw packets carry no policy event (too high-volume, rarely
    /// meaningful); connections and app-layer transactions do.
    public static func from(_ event: NetworkEvent) -> [PolicyEvent] {
        switch event {
        case .packet, .weird:
            return []
        case .connection(let record):
            return [connectionStateRemove(record)]
        case .transaction(let transaction, let date):
            let ts = date.timeIntervalSince1970
            var events: [PolicyEvent] = []
            switch transaction.type {
            case "http", "http2", "http3": events.append(httpRequest(transaction, ts: ts))
            case "dns": events.append(dnsRequest(transaction, ts: ts))
            case "tls": events.append(sslEstablished(transaction, ts: ts))
            case "ssh": events.append(sshEstablished(transaction, ts: ts))
            default:
                if let log = ProtocolLog(transactionType: transaction.type) {
                    events.append(request(transaction, log: log, ts: ts))
                }
            }
            if let login = loginAttempt(transaction, ts: ts) { events.append(login) }
            // A transaction that carried a file also raises a file_hash
            // event, so a policy can flag a downloaded hash or MIME type.
            for file in transaction.files {
                events.append(fileHash(transaction, file: file, ts: ts))
            }
            events += contentEvents(transaction, ts: ts)
            return events
        }
    }

    static func endpointFields(
        client: Endpoint, server: Endpoint
    ) -> [String: PolicyValue] {
        [
            "id.orig_h": .address(client.address),
            "id.orig_p": .port(client.port),
            "id.resp_h": .address(server.address),
            "id.resp_p": .port(server.port),
            "local_orig": .bool(isLocal(client.address)),
            "local_resp": .bool(isLocal(server.address)),
        ]
    }

    /// Whether an address belongs to a private or link-local network.
    static func isLocal(_ address: String) -> Bool {
        if let value = PacketInspection.parseIPv4(address) {
            return value >> 24 == 10 || value >> 24 == 127  // 10/8 and 127/8
                || value >> 20 == 0xAC1 || value >> 16 == 0xC0A8  // 172.16/12 and 192.168/16
                || value >> 16 == 0xA9FE || value >> 22 == 0x191  // 169.254/16 and 100.64/10
        }
        guard let end = address.firstIndex(of: ":"), let group = UInt16(address[..<end], radix: 16)
        else { return address == "::1" }
        return group >> 9 == 0x7E || group >> 6 == 0x3FA  // fc00::/7 and fe80::/10
    }

    /// A command of a protocol whose log has one line for each, such as
    /// `smtp_request` or `kerberos_request`. The fields are the log's columns.
    private static func request(_ event: TransactionEvent, log: ProtocolLog, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["request"] = event.query.map(PolicyValue.string) ?? .unset
        fields["response"] = event.response.map(PolicyValue.string) ?? .unset
        fields["outcome"] = .string(event.status.rawValue)
        for (name, field) in log.fields {
            fields[name] = event.inspectionText(field).map(PolicyValue.string) ?? .unset
        }
        if log == .ldap {
            // "success (200 entries)"
            fields["entries"] = event.response?.split(separator: "(").last
                .flatMap { $0.hasSuffix(" entries)") ? Int($0.dropLast(9)) : nil }
                .map(PolicyValue.count) ?? .unset
        }
        return PolicyEvent(name: "\(log.rawValue)_request", ts: ts, fields: fields)
    }

    /// A login that the server accepted or refused. Steps in between, and
    /// protocols that encrypt their logins, such as SSH, raise nothing.
    private static func loginAttempt(_ event: TransactionEvent, ts: Double) -> PolicyEvent? {
        guard event.status == .ok || event.status == .error else { return nil }
        let isOK = event.status == .ok
        let words = (event.query ?? "").split(separator: " ", maxSplits: 2).map(String.init)
        var user: String?
        let success: Bool
        switch event.type {
        case "http", "http2", "http3":
            guard let credentials = authorization(event) else { return nil }
            (user, success) = (credentials.user, event.inspectionText(.httpStatus) != "401")
        case "ftp":
            guard words.first == "PASS" else { return nil }
            (user, success) = (event.inspectionText(.ftpUser), isOK)
        case "smtp":
            guard words.first == "AUTH" else { return nil }
            success = isOK
        case "imap":
            guard let verb = words.first, ["LOGIN", "AUTHENTICATE"].contains(verb) else { return nil }
            success = isOK
            if verb == "LOGIN", words.count > 1 { user = words[1] }
        case "pop3":
            guard let verb = words.first, ["PASS", "APOP", "AUTH"].contains(verb) else { return nil }
            success = isOK
            if verb == "APOP", words.count > 1 { user = words[1] }
        case "mysql", "pgsql":
            // Errors such as too many connections say nothing about the password.
            guard words.first == "LOGIN",
                isOK || !Set(event.details["error"]).isDisjoint(with: ["1045", "28P01", "28000"])
            else { return nil }
            (user, success) = (event.inspectionText(.dbUser), isOK)
        case "ssh-auth":
            // Only with the keys of the connection.
            guard let method = words.first, method != "none", !method.hasSuffix("-query") else { return nil }
            (user, success) = (event.details["user"].first, isOK)
        case "redis":
            guard words.first == "AUTH" else { return nil }
            success = isOK
        case "ldap":
            guard event.inspectionText(.ldapOperation) == "BIND",
                let code = event.inspectionText(.ldapResultCode), ["0", "49"].contains(code)
            else { return nil }
            (user, success) = (event.inspectionText(.ldapBindDN), code == "0")
        case "smb":
            // 0xc0000016 asks for the next step.
            guard event.inspectionText(.smbCommand) == "SESSION_SETUP",
                let status = event.inspectionText(.smbStatus), status != "0xc0000016"
            else { return nil }
            (user, success) = (event.inspectionText(.ntlmUser), isOK)
        case "krb5":
            // Error 24 is a wrong password. The others are about something else.
            guard words.first == "AS-REQ", isOK || event.inspectionText(.krbErrorCode) == "24"
            else { return nil }
            (user, success) = (event.inspectionText(.krbClient), isOK)
        case "sip":
            // Without credentials, a refusal only asks for them.
            guard let name = event.inspectionText(.sipUser) else { return nil }
            (user, success) = (name, !["401", "403", "407"].contains((event.response ?? "").prefix(3)))
        case "rdp":
            // Only with the secrets: CredSSP is inside TLS. The client goes on once it worked.
            guard !event.details["auth"].isEmpty else { return nil }
            let isRefused = !isOK && ["STATUS_", "ACCESS_", "authorization-", "0x"].contains { (event.response ?? "").hasPrefix($0) }
            guard isRefused || event.inspectionText(.rdpClientName) != nil else { return nil }
            (user, success) = (event.inspectionText(.rdpUser), !isRefused)
        case "tacacs":
            guard words.first == "authentication", let answer = event.response, ["pass", "fail"].contains(answer)
            else { return nil }
            (user, success) = (event.inspectionText(.tacacsUser), isOK)
        case "radius":
            // A challenge asks for the next step.
            guard let answer = event.response, ["Access-Accept", "Access-Reject"].contains(answer) else { return nil }
            (user, success) = (event.inspectionText(.radiusUser), isOK)
        case "ntlm":
            // SMB and LDAP raise the event themselves.
            guard event.details["carrier"] == ["http"] else { return nil }
            (user, success) = (event.inspectionText(.ntlmUser), isOK)
        case "mqtt":
            // Another refusal says nothing about the password.
            guard words.first == "CONNECT", event.details["flag"].contains(where: { $0 == "user" || $0 == "password" }),
                isOK || ["Bad user name or password", "Bad User Name or Password", "Not authorized"].contains(event.response)
            else { return nil }
            (user, success) = (event.inspectionText(.mqttUser), isOK)
        case "rfb":
            guard ["VNC Authentication", "Apple Remote Desktop"].contains(event.inspectionText(.rfbSecurity)) else { return nil }
            success = isOK
        case "irc":
            guard let verb = words.first, ["PASS", "OPER", "AUTHENTICATE"].contains(verb) else { return nil }
            success = isOK
            user = verb == "OPER" && words.count > 1 ? words[1] : event.inspectionText(.ircUser)
        case "xmpp":
            guard words.first == "AUTH" else { return nil }
            success = isOK
        case "telnet", "rlogin":
            guard words.first == "LOGIN" else { return nil }
            (user, success) = (event.inspectionText(.loginUser), isOK)
        case "ncp":
            guard event.query?.hasPrefix("BINDERY.") == true, words.first?.hasSuffix("LOGIN") == true else { return nil }
            (user, success) = (event.inspectionText(.ncpUser), isOK)
        case "rsh":
            // Other errors are about the command or the connection.
            let answer = (event.response ?? "").lowercased()
            guard isOK || ["denied", "incorrect"].contains(where: answer.contains) else { return nil }
            (user, success) = (event.inspectionText(.loginUser), isOK)
        default:
            return nil
        }
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["protocol"] = .string(event.type)
        fields["user"] = user.map(PolicyValue.string) ?? .unset
        fields["success"] = .bool(success)
        return PolicyEvent(name: "login_attempt", ts: ts, fields: fields)
    }

    private struct Credentials { let user: String? }

    /// The credentials of an HTTP request, with the name if they show it.
    private static func authorization(_ event: TransactionEvent) -> Credentials? {
        guard let header = event.inspectionText(.httpHeader) else { return nil }
        let name = "authorization:"
        guard let line = header.split(whereSeparator: \.isNewline)
            .first(where: { $0.prefix(name.count).lowercased() == name })
        else { return nil }
        let parts = line.dropFirst(name.count).split(separator: " ")
        // NTLM takes several requests, and has a transaction of its own.
        if parts.count == 2, ["ntlm", "negotiate"].contains(parts[0].lowercased()),
            Data(base64Encoded: String(parts[1]))?.range(of: Data("NTLMSSP\0".utf8)) != nil
        {
            return nil
        }
        guard parts.count == 2, parts[0].lowercased() == "basic",
            let decoded = Data(base64Encoded: String(parts[1])),
            let colon = decoded.firstIndex(of: UInt8(ascii: ":"))
        else { return Credentials(user: nil) }
        return Credentials(user: String(decoding: decoded[..<colon], as: UTF8.self))
    }

    private static func connectionStateRemove(_ record: ConnectionRecord) -> PolicyEvent {
        PolicyEvent(name: "connection_state_remove", ts: record.ts, fields: [
            "uid": .string(record.uid),
            "id.orig_h": .address(record.originatorAddress),
            "id.orig_p": .port(record.originatorPort),
            "id.resp_h": .address(record.responderAddress),
            "id.resp_p": .port(record.responderPort),
            "local_orig": .bool(isLocal(record.originatorAddress)),
            "local_resp": .bool(isLocal(record.responderAddress)),
            "proto": .string(record.proto),
            "service": record.service.map(PolicyValue.string) ?? .unset,
            "duration": .interval(record.duration),
            "orig_bytes": .count(record.originatorBytes),
            "resp_bytes": .count(record.responderBytes),
            "orig_pkts": .count(record.originatorPackets),
            "resp_pkts": .count(record.responderPackets),
            "missed_bytes": .count(record.missedBytes),
            "conn_state": .string(record.connectionState),
            "history": .string(record.history),
        ])
    }

    private static func httpRequest(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["method"] = event.inspectionText(.httpMethod).map(PolicyValue.string) ?? .unset
        fields["host"] = event.inspectionText(.httpHost).map(PolicyValue.string) ?? .unset
        fields["uri"] = event.inspectionText(.httpUri).map(PolicyValue.string) ?? .unset
        fields["user_agent"] = event.inspectionText(.httpUserAgent).map(PolicyValue.string) ?? .unset
        fields["status_code"] = event.inspectionText(.httpStatus).flatMap(Int.init).map(PolicyValue.count) ?? .unset
        return PolicyEvent(name: "http_request", ts: ts, fields: fields)
    }

    private static func dnsRequest(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["proto"] = .string(event.transport)
        let query = event.inspectionText(.dnsQuery) ?? event.query
        fields["query"] = query.map(PolicyValue.string) ?? .unset
        fields["query_length"] = query.map { .count($0.utf8.count) } ?? .unset
        // Not the registered domain, which only a list of public suffixes can
        // tell: a name below "co.uk" has the parent "co.uk".
        fields["query_parent"] = query.map {
            .string($0.split(separator: ".").suffix(2).joined(separator: ".").lowercased())
        } ?? .unset
        fields["qtype"] = DNSFields.queryType(fromQuerySummary: event.query).map(PolicyValue.string) ?? .unset
        fields["rcode"] = DNSFields.responseCode(fromResponseSummary: event.response).map(PolicyValue.string) ?? .unset
        fields["answers"] = DNSFields.answerCount(fromResponseSummary: event.response).map(PolicyValue.count) ?? .unset
        // The answer rdata, comma-joined ("93.184.216.34,alias.example"),
        // so a policy can `contains`-match resolved addresses or targets.
        fields["answer_rdata"] = event.dnsAnswers.isEmpty
            ? .unset
            : .string(event.dnsAnswers.map(\.rdata).joined(separator: ","))
        return PolicyEvent(name: "dns_request", ts: ts, fields: fields)
    }

    private static func fileHash(_ event: TransactionEvent, file: FileInfo, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["is_orig"] = .bool(file.fromClient)
        fields["fuid"] = .string(file.fuid)
        fields["source"] = .string(file.source)
        fields["mime_type"] = file.mimeType.map(PolicyValue.string) ?? .unset
        fields["total_bytes"] = .count(file.totalBytes)
        fields["missing_bytes"] = .count(file.missingBytes ?? 0)
        fields["md5"] = file.md5.isEmpty ? .unset : .string(file.md5)
        fields["sha1"] = file.sha1.isEmpty ? .unset : .string(file.sha1)
        fields["sha256"] = file.sha256.isEmpty ? .unset : .string(file.sha256)
        return PolicyEvent(name: "file_hash", ts: ts, fields: fields)
    }

    private static func sslEstablished(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["server_name"] = event.inspectionText(.tlsSni).map(PolicyValue.string) ?? .unset
        fields["ja4"] = event.inspectionText(.tlsJa4).map(PolicyValue.string) ?? .unset
        fields["ja4s"] = event.inspectionText(.tlsJa4s).map(PolicyValue.string) ?? .unset
        fields["ja3"] = event.inspectionText(.tlsJa3).map(PolicyValue.string) ?? .unset
        fields["ja3s"] = event.inspectionText(.tlsJa3s).map(PolicyValue.string) ?? .unset
        fields["next_protocol"] = event.inspectionText(.tlsAlpn).map(PolicyValue.string) ?? .unset
        // Typed fields from the analyzer, with the rendered
        // "version, cipher" response as a fallback for older events.
        var version = event.inspectionText(.tlsVersion)
        var cipher = event.inspectionText(.tlsCipher)
        if version == nil || cipher == nil, event.status != .error,
           let response = event.response, response.contains(", ") {
            let parts = response.components(separatedBy: ", ")
            version = version ?? parts.first
            cipher = cipher ?? (parts.count > 1 ? parts[1] : nil)
        }
        fields["version"] = version.map(PolicyValue.string) ?? .unset
        fields["cipher"] = cipher.map(PolicyValue.string) ?? .unset
        // Leaf-certificate facts (TLS ≤ 1.2 — encrypted in 1.3, unset).
        if let leaf = event.certificates.first {
            fields["cert_subject"] = .string(leaf.subject)
            fields["cert_issuer"] = .string(leaf.issuer)
            fields["cert_fingerprint"] = .string(leaf.sha1)
            fields["self_signed"] = .bool(leaf.isSelfIssued)
            fields["cert_expired"] = .bool(leaf.isExpired(at: ts))
            fields["cert_chain_len"] = .count(event.certificates.count)
        } else {
            fields["cert_subject"] = .unset
            fields["cert_issuer"] = .unset
            fields["cert_fingerprint"] = .unset
            fields["self_signed"] = .unset
            fields["cert_expired"] = .unset
            fields["cert_chain_len"] = .unset
        }
        return PolicyEvent(name: "ssl_established", ts: ts, fields: fields)
    }

    private static func sshEstablished(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["client"] = event.inspectionText(.sshClientVersion).map(PolicyValue.string) ?? .unset
        fields["server"] = event.inspectionText(.sshServerVersion).map(PolicyValue.string) ?? .unset
        fields["hassh"] = event.inspectionText(.sshHassh).map(PolicyValue.string) ?? .unset
        fields["hassh_server"] = event.inspectionText(.sshHasshServer).map(PolicyValue.string) ?? .unset
        return PolicyEvent(name: "ssh_established", ts: ts, fields: fields)
    }
}
