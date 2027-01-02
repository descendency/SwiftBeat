import Foundation
import SwiftFlowCore
import SwiftBeatZeek
import Testing
@testable import SwiftBeatCapture
@testable import SwiftBeatCore

/// The logs and policy events of mail, FTP, SMB, Kerberos, LDAP and databases.
@Suite("Command logs")
struct CommandLogTests {
    private func transaction(
        _ type: String, _ query: String?, _ response: String? = nil, _ status: Transaction.Status = .ok,
        _ buffers: [TransactionField: String] = [:]
    ) -> Transaction {
        var transaction = Transaction(
            type: type, transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 4000),
            server: FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 9),
            start: .zero, latency: .milliseconds(250), status: status,
            query: query, response: response, bytesOut: 1, bytesIn: 1)
        transaction.uid = "C1"
        transaction.buffers = buffers.mapValues { Array($0.utf8) }
        return transaction
    }
    private func transaction(
        _ type: String, _ query: String, _ response: String = "", _ buffers: [TransactionField: String]
    ) -> Transaction { transaction(type, query, response, .ok, buffers) }
    private let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 1000), offset: .zero)

    @Test("Every line has as many columns as its header", arguments: ProtocolLog.allCases)
    func columns(_ log: ProtocolLog) throws {
        let type = [ProtocolLog.kerberos: "krb5", .postgresql: "pgsql"][log] ?? log.rawValue
        let values = Dictionary(uniqueKeysWithValues: log.fields.map { ($0.field, "\($0.name)\tx") })
        let line = try #require(
            ZeekEventRenderer().lines(for: .transaction(transaction(type, "a\nb", nil, .unanswered, values), time)).first)
        #expect(line.log == log.rawValue)
        let columns = line.line.split(separator: "\t", omittingEmptySubsequences: false)
        let header = try #require(ZeekEventRenderer.header(for: log.rawValue)).split(separator: "\t")
        #expect(columns.count == header.count)
        #expect(columns[6...9] == ["0.250000", "a\\x0ab", "-", "unanswered"])
        #expect(columns.dropFirst(10).dropLast().elementsEqual(log.fields.map { "\($0.name)\\x09x" }))
        #expect(columns.last == "-")
    }

    @Test("JSON lines use the column names, and leave out what is not set")
    func json() throws {
        let login = transaction("ftp", "PASV", "227 ok", [.ftpUser: "ann", .ftpDataEndpoint: "2001:db8::1:5000"])
        let line = try #require(
            ZeekEventRenderer().jsonLines(for: .transaction(login, time), encoder: JSONEncoder()).first)
        let object = try #require(
            JSONSerialization.jsonObject(with: Data(line.line.utf8)) as? [String: Any])
        #expect(object["user"] as? String == "ann")
        #expect(object["id.resp_h"] as? String == "10.0.0.9")
        #expect(object["data_channel"] as? String == "[2001:db8::1]:5000")
        #expect(object["duration"] as? Double == 0.25)
        #expect(object["arg"] == nil)
    }

    @Test("LogSet writes and counts a command log")
    func logSet() throws {
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let logs = LogSet(directory: directory, format: .tsv)
        logs.handle(.transaction(transaction("krb5", "AS-REQ", "AS-REP", [.krbClient: "ann"]), time))
        logs.close()
        #expect(logs.totals.protocols == ["kerberos": 1])
        let text = try String(contentsOfFile: directory + "/kerberos.log", encoding: .utf8)
        #expect(text.split(separator: "\n").count == 2)
    }

    private func events(_ transaction: Transaction) -> [PolicyEvent] {
        PolicyEvent.from(.transaction(TransactionEvent(transaction: transaction), Date()))
    }

    @Test("A command raises an event with the fields of its log")
    func requestEvent() throws {
        let event = try #require(
            events(transaction("krb5", "TGS-REQ ann", "TGS-REP", [.krbCipher: "23"])).first)
        #expect(event.name == "kerberos_request")
        #expect(event.string("cipher") == "23")
        #expect(event.string("outcome") == "ok")
        #expect(!event.isSet("error_code"))
    }

    @Test("Logins of every protocol raise the same event")
    func logins() {
        func check(_ transaction: Transaction, _ user: String?, _ success: Bool?, line: Int = #line) {
            let login = events(transaction).first { $0.name == "login_attempt" }
            #expect(login?["success"]?.boolValue == success, "line \(line)")
            #expect(login?.string("user") == user, "line \(line)")
        }
        let basic = "Host: x\r\nauthorization: Basic " + Data("ann:secret".utf8).base64EncodedString() + "\r\n"
        check(transaction("http", "GET /", "401", .error, [.httpHeader: basic, .httpStatus: "401"]), "ann", false)
        check(transaction("http", "GET /", "404", .error, [.httpHeader: basic, .httpStatus: "404"]), "ann", true)
        check(transaction("http", "GET /", "200", [.httpHeader: "Authorization: Bearer x", .httpStatus: "200"]), nil, true)
        check(transaction("http", "GET /", "401", .error, [.httpHeader: "Host: x", .httpStatus: "401"]), nil, nil)
        check(transaction("ftp", "USER ann", "331 Password", [.ftpUser: "ann"]), nil, nil)
        check(transaction("ftp", "PASS ***", "530 No", .error, [.ftpUser: "ann"]), "ann", false)
        check(transaction("smtp", "AUTH LOGIN", "535 No", .error), nil, false)
        check(transaction("smtp", "QUIT", "221 Bye"), nil, nil)
        check(transaction("imap", "LOGIN ann ***", "NO", .error), "ann", false)
        check(transaction("imap", "SELECT INBOX", "OK"), nil, nil)
        check(transaction("pop3", "APOP ann ***", "+OK"), "ann", true)
        check(transaction("pop3", "PASS ***", nil, .unanswered), nil, nil)
        check(transaction("redis", "AUTH ***", "WRONGPASS", .error), nil, false)
        check(transaction("ldap", "BIND cn=ann", "error(49)", .error,
            [.ldapOperation: "BIND", .ldapResultCode: "49", .ldapBindDN: "cn=ann"]), "cn=ann", false)
        check(transaction("ldap", "BIND SASL", "saslBindInProgress",
            [.ldapOperation: "BIND", .ldapResultCode: "14"]), nil, nil)
        check(transaction("smb", "SESSION_SETUP", "ERR", .error,
            [.smbCommand: "SESSION_SETUP", .smbStatus: "0xc000006d", .ntlmUser: "ann"]), "ann", false)
        check(transaction("smb", "SESSION_SETUP", "OK",
            [.smbCommand: "SESSION_SETUP", .smbStatus: "0xc0000016"]), nil, nil)
        check(transaction("krb5", "AS-REQ ann", "KRB-ERROR(24)", .error,
            [.krbErrorCode: "24", .krbClient: "ann"]), "ann", false)
        // The server only asks for a proof here.
        check(transaction("krb5", "AS-REQ ann", "KRB-ERROR(25)", .error,
            [.krbErrorCode: "25", .krbClient: "ann"]), nil, nil)
    }

    @Test("Logins of databases and SSH")
    func databaseLogins() {
        func login(_ type: String, _ query: String, _ status: Transaction.Status, _ details: [String: String]) -> [PolicyValue?] {
            var value = transaction(type, query, nil, status, type == "ssh-auth" ? [:] : [.dbUser: "ann"])
            for (name, text) in details { value.details.add(name, text) }
            let event = events(value).first { $0.name == "login_attempt" }
            return [event?["user"], event?["success"]]
        }
        #expect(login("mysql", "LOGIN", .ok, [:]) == [.string("ann"), .bool(true)])
        #expect(login("mysql", "LOGIN", .error, ["error": "1045"]) == [.string("ann"), .bool(false)])
        #expect(login("pgsql", "LOGIN", .error, ["error": "28P01"]) == [.string("ann"), .bool(false)])
        // Too many connections, which says nothing about the password.
        #expect(login("mysql", "LOGIN", .error, ["error": "1040"]) == [nil, nil])
        #expect(login("mysql", "SELECT 1", .ok, [:]) == [nil, nil])
        #expect(login("ssh-auth", "password", .error, ["user": "ann"]) == [.string("ann"), .bool(false)])
        #expect(login("ssh-auth", "publickey", .ok, ["user": "ann"]) == [.string("ann"), .bool(true)])
        // The client asks which methods and keys the server takes.
        #expect(login("ssh-auth", "none", .error, ["user": "ann"]) == [nil, nil])
        #expect(login("ssh-auth", "publickey-query", .ok, ["user": "ann"]) == [nil, nil])
    }

    @Test("Logins of phones and network devices")
    func deviceLogins() {
        func login(_ transaction: Transaction) -> [PolicyValue?] {
            let event = events(transaction).first { $0.name == "login_attempt" }
            return [event?["user"], event?["success"]]
        }
        let register = { (answer: String, user: String?) in
            self.transaction(
                "sip", "REGISTER sip:x.test", answer, answer.hasPrefix("2") ? .ok : .error,
                user.map { [.sipUser: $0] } ?? [:])
        }
        #expect(login(register("401 Unauthorized", nil)) == [nil, nil])
        #expect(login(register("200 OK", "ann")) == [.string("ann"), .bool(true)])
        #expect(login(register("403 Forbidden", "ann")) == [.string("ann"), .bool(false)])
        // A busy phone does not refuse the caller.
        #expect(login(register("486 Busy Here", "ann")) == [.string("ann"), .bool(true)])
        #expect(
            login(transaction("tacacs", "authentication ann", "fail", .error, [.tacacsUser: "ann"]))
                == [.string("ann"), .bool(false)])
        #expect(login(transaction("tacacs", "authentication", "hidden")) == [nil, nil])
        #expect(login(transaction("tacacs", "authorization ann show", "pass-add")) == [nil, nil])
        func connect(_ answer: String, _ flag: String?, _ isOK: Bool) -> Transaction {
            var request = transaction("mqtt", "CONNECT me", answer, isOK ? .ok : .error, flag == nil ? [:] : [.mqttUser: "ann"])
            request.details.add("flag", flag)
            return request
        }
        #expect(login(connect("Connection Accepted", "user", true)) == [.string("ann"), .bool(true)])
        #expect(login(connect("Not authorized", "user", false)) == [.string("ann"), .bool(false)])
        #expect(login(connect("Server unavailable", "user", false)) == [nil, nil])
        #expect(login(connect("Connection Accepted", nil, true)) == [nil, nil])
        #expect(
            login(transaction("rfb", "RFB 3.8", "authentication failed", .error, [.rfbSecurity: "VNC Authentication"]))
                == [.unset, .bool(false)])
        #expect(login(transaction("rfb", "RFB 3.8", "8x8", [.rfbSecurity: "None"])) == [nil, nil])
        #expect(login(transaction("irc", "OPER ann ***", "381 Yes")) == [.string("ann"), .bool(true)])
        #expect(login(transaction("irc", "JOIN #a", "JOIN")) == [nil, nil])
        #expect(login(transaction("xmpp", "AUTH PLAIN", "not-authorized", .error)) == [.unset, .bool(false)])
        let radius = { (answer: String) in
            self.transaction("radius", "Access-Request ann", answer, answer == "Access-Reject" ? .error : .ok, [.radiusUser: "ann"])
        }
        #expect(login(radius("Access-Accept")) == [.string("ann"), .bool(true)])
        #expect(login(radius("Access-Reject")) == [.string("ann"), .bool(false)])
        #expect(login(radius("Access-Challenge")) == [nil, nil])
        #expect(login(radius("Accounting-Response")) == [nil, nil])
    }

    @Test("NTLM over HTTP is one login, and SMB and LDAP tell theirs themselves")
    func ntlmLogins() {
        func login(_ transaction: Transaction) -> [PolicyValue?] {
            let event = events(transaction).first { $0.name == "login_attempt" }
            return [event?["user"], event?["success"]]
        }
        for token in ["NTLMSSP\0\u{1}", "xxNTLMSSP\0\u{1}"] {
            let header = "Authorization: Negotiate " + Data(token.utf8).base64EncodedString()
            #expect(login(transaction("http", "GET /", "401", .error, [.httpHeader: header, .httpStatus: "401"])) == [nil, nil])
        }
        // Kerberos in the same header.
        let header = "Authorization: Negotiate YIIB"
        #expect(login(transaction("http", "GET /", "200", [.httpHeader: header, .httpStatus: "200"])) == [.unset, .bool(true)])
        for (carrier, expected) in [("http", [.string("ann"), .bool(false)]), ("smb", [nil, nil]), ("ldap", [nil, nil])]
            as [(String, [PolicyValue?])]
        {
            var value = transaction("ntlm", "X\\ann", "refused", .error, [.ntlmUser: "ann"])
            value.details.add("carrier", carrier)
            #expect(login(value) == expected)
        }
    }

    @Test("Syslog over UDP and TACACS+ with its secret reach their logs")
    func infrastructure() async throws {
        let ack = PcapFixture.TCPFlags(ack: true)
        let message = Array("<34>Oct 11 22:14:15 web1 su: failed".utf8)
        func tcp(_ sequence: UInt32, _ bytes: [UInt8], _ flags: PcapFixture.TCPFlags, client: Bool = true) -> [UInt8] {
            PcapFixture.tcpFrame(
                fromClient: client, seq: sequence, ack: client ? 5001 : 1001, flags: flags, payload: bytes,
                serverPort: 49)
        }
        // An accounting request in the clear. The secret is not needed for it, but must do no harm.
        let body: [UInt8] = [2, 6, 1, 1, 1, 3, 0, 0, 0] + Array("ann".utf8)
        let request: [UInt8] = [0xC0, 3, 1, 1, 0, 0, 0, 5, 0, 0, 0, UInt8(body.count)] + body
        let frames = [
            tcp(1000, [], .init(syn: true)), tcp(5000, [], .init(syn: true, ack: true), client: false),
            tcp(1001, request, ack), tcp(5001, [0xC0, 3, 2, 1, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 0, 1], ack, client: false),
            PcapFixture.udpFrame(port: 514, payload: message),
        ]
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        let url = try PcapFixture.write(frames: frames)
        defer {
            try? FileManager.default.removeItem(atPath: directory)
            try? FileManager.default.removeItem(at: url)
        }
        let logs = LogSet(directory: directory, format: .json)
        let engine = AnalysisEngine(secrets: SessionSecrets(tacacs: "secret"))
        _ = try await engine.run(openFileSource(path: url.path, filter: nil).packets(), logs: logs)
        logs.close()
        #expect(logs.totals.protocols == ["tacacs": 1, "syslog": 1])
        let text = try String(contentsOfFile: directory + "/tacacs.log", encoding: .utf8)
        #expect(text.contains(#""request":"accounting start ann""#))
        let lines = try String(contentsOfFile: directory + "/syslog.log", encoding: .utf8)
        #expect(lines.contains(#""program":"su""#))
        let connections = try String(contentsOfFile: directory + "/conn.log", encoding: .utf8)
        #expect(connections.contains(#""service":"syslog""#))
    }

    @Test("Private and link-local addresses are local")
    func local() {
        for address in ["10.1.2.3", "127.0.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.1.1",
            "100.64.0.1", "100.127.0.1", "fd00::1", "fc00::1", "fe80::1", "::1"] {
            #expect(PolicyEvent.isLocal(address), "\(address)")
        }
        for address in ["11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1", "169.253.1.1", "100.63.0.1",
            "100.128.0.1", "8.8.8.8", "2001:db8::1", "ff02::1", "::ffff:a00:1", ""] {
            #expect(!PolicyEvent.isLocal(address), "\(address)")
        }
    }

    @Test("A lookup shows its length and the parent of its name")
    func lookupFields() throws {
        let event = try #require(events(transaction("dns", "TXT A.b.Example.ORG", "", [.dnsQuery: "A.b.Example.ORG"])).first)
        #expect(event.string("query_parent") == "example.org")
        #expect(event.int("query_length") == 15)
    }

    @Test("Mail in a capture reaches its log, and conn.log names it on any port")
    func capture() async throws {
        let ack = PcapFixture.TCPFlags(ack: true)
        var frames: [[UInt8]] = []
        var next: [Bool: UInt32] = [true: 1000, false: 5000]
        func send(_ client: Bool, _ text: String = "", _ flags: PcapFixture.TCPFlags? = nil) {
            frames.append(PcapFixture.tcpFrame(
                fromClient: client, seq: next[client]!, ack: next[!client]!, flags: flags ?? ack,
                payload: Array(text.utf8), serverPort: 2525))
            next[client]! += UInt32(text.utf8.count) + (flags == nil ? 0 : 1)
        }
        send(true, "", .init(syn: true))
        send(false, "", .init(syn: true, ack: true))
        send(false, "220 mail.example.test ESMTP\r\n")
        send(true, "EHLO a.test\r\n")
        send(false, "250 mail.example.test\r\n")
        send(true, "MAIL FROM:<ann@example.test>\r\n")
        send(false, "250 Ok\r\n")
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        let url = try PcapFixture.write(frames: frames)
        defer {
            try? FileManager.default.removeItem(atPath: directory)
            try? FileManager.default.removeItem(at: url)
        }
        let logs = LogSet(directory: directory, format: .json)
        _ = try await AnalysisEngine().run(openFileSource(path: url.path, filter: nil).packets(), logs: logs)
        logs.close()
        #expect(logs.totals.protocols == ["smtp": 2])
        let mail = try String(contentsOfFile: directory + "/smtp.log", encoding: .utf8)
        #expect(mail.contains(#""mailfrom":"ann@example.test""#))
        let connections = try String(contentsOfFile: directory + "/conn.log", encoding: .utf8)
        #expect(connections.contains(#""service":"smtp""#))
    }
}
