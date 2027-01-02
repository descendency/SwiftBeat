import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// The logs of `--layout zeek` that put several messages together, and those
/// with one line for each message.
@Suite("Zeek layout of sessions")
struct ZeekSessionTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000)
    private let server = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 25)

    /// `facts` has `name=value` for each, separated by `|`.
    private func event(
        _ type: String, _ query: String? = nil, _ response: String? = nil, facts: [String] = [],
        buffers: [TransactionField: String] = [:], files: [FileObject] = [], status: Transaction.Status = .ok,
        details: [(String, String)] = [], at second: Int = 0, uid: String = "C1", isMinor: Bool = false
    ) -> FlowEvent {
        var notes = ProtocolDetails()
        for (name, value) in details { notes.add(name, value) }
        var transaction = Transaction(
            type: type, transport: .tcp, client: client, server: server, start: .seconds(second),
            latency: status == .unanswered ? nil : .milliseconds(5), status: status, query: query, response: response,
            bytesOut: 0, bytesIn: 0, uid: uid, buffers: buffers.mapValues { Array($0.utf8) }, details: notes,
            files: files,
            facts: facts.map { text in
                var facts = ProtocolFacts()
                for item in text.split(separator: "|") {
                    let parts = item.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                    facts.add(String(parts[0]), String(parts[1]))
                }
                return facts
            })
        transaction.isMinor = isMinor
        return .transaction(
            transaction, CaptureTime(wallClock: Date(timeIntervalSince1970: 100 + Double(second)), offset: .seconds(second)))
    }

    private func file(_ fuid: String, _ source: String) -> FileObject {
        FileObject(
            fuid: fuid, source: source, fromClient: false, mimeType: "text/plain", totalBytes: 5, md5: "", sha256: "")
    }

    /// The columns with a value, by name.
    private func columns(_ row: ZeekRow) throws -> [String: String] {
        let schema = try #require(ZeekLayout.schema(of: row.log))
        let values = row.line(schema).split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        #expect(Set(row.values.keys).isSubset(of: schema.columns.map(\.name)))
        #expect(values.count == schema.columns.count)
        return Dictionary(uniqueKeysWithValues: zip(schema.columns.map(\.name), values)).filter { $0.value != "-" }
    }

    private func rows(_ events: [FlowEvent], _ layout: inout ZeekLayout) throws -> [[String: String]] {
        try events.flatMap { layout.overdue(at: $0) + (layout.rows(for: $0) ?? []) }.map(columns)
    }

    @Test("smtp.log has one line for each message")
    func mail() throws {
        var layout = ZeekLayout()
        let header = "from=Ann <a@x>|to=b@x, \"C, D\" <c@x>|subject=Hi|received=from a ([10.1.1.1]) by b (IPv6:2001:db8::5)|received=from c (192.0.2.7)"
        let out = try rows(
            [
                event("smtp", "EHLO me", "250 mx"), event("smtp", "MAIL FROM:<a@x> SIZE=9", "250 ok"),
                event("smtp", "RCPT TO:<b@x>", "250 ok"), event("smtp", "RCPT TO:<c@x>", "250 ok"),
                event("smtp", "RCPT TO:<b@x>", "250 ok"), event("smtp", "DATA", "354 go"),
                event("smtp", "DATA_END", "250 queued", facts: [header], files: [file("F1", "SMTP")]),
                event("smtp", "STARTTLS", "220 go"),
            ], &layout)
        #expect(out.count == 1)
        let row = try #require(out.first)
        #expect(row["helo"] == "me" && row["mailfrom"] == "a@x" && row["rcptto"] == "b@x,c@x" && row["tls"] == "F")
        #expect(row["to"] == "b@x,\"C\\x2c D\" <c@x>" && row["subject"] == "Hi" && row["last_reply"] == "250 queued")
        #expect(row["path"] == "10.0.0.2,10.0.0.1,2001:db8::5,192.0.2.7" && row["fuids"] == "F1")
        #expect(row["first_received"] == "from c (192.0.2.7)" && row["trans_depth"] == "1")
        // What follows has no message, but the connection is encrypted.
        let rest = try layout.finish().map(columns)
        #expect(rest.count == 1 && rest[0]["tls"] == "T" && rest[0]["trans_depth"] == "2" && rest[0]["helo"] == "me")
    }

    @Test("ftp.log follows the directory, and waits for the file of a command")
    func transfer() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event("ftp", facts: ["command=USER|argument=ann|code=331|reply=password"]),
                event("ftp", facts: ["command=PASS|code=230|reply=in"]),
                event("ftp", facts: ["command=CWD|argument=pub/a|code=250|reply=ok"]),
                event("ftp", facts: ["command=CWD|argument=../b|code=250|reply=ok"]),
                event(
                    "ftp", facts: ["command=PASV|argument=|code=227|reply=go"], buffers: [.ftpDataEndpoint: "10.0.0.2:5000"]),
                event("ftp", facts: ["command=RETR|argument=c.txt|code=226|reply=done|preliminaryReply=c.txt (5 bytes)."]),
                event("ftp-data", buffers: [.ftpControlUID: "C1"], files: [file("F9", "FTP")], uid: "C2"),
                event("ftp", facts: ["command=RETR|argument=/etc/x|code=550|reply=no"], status: .error),
            ], &layout)
        #expect(out.map { $0["command"] } == ["PASV", "RETR", "RETR"])
        #expect(out.allSatisfy { $0["user"] == "ann" && $0["password"] == "<hidden>" })
        #expect(out[0]["data_channel.resp_p"] == "5000" && out[0]["data_channel.passive"] == "T")
        #expect(out[1]["arg"] == "ftp://10.0.0.2/./pub/b/c.txt" && out[1]["file_size"] == "5")
        #expect(out[1]["fuid"] == "F9" && out[1]["mime_type"] == "text/plain")
        #expect(out[2]["arg"] == "ftp://10.0.0.2/etc/x" && out[2]["fuid"] == nil)
        #expect(layout.finish().isEmpty)
        // Something is logged of a session without files too.
        _ = try rows([event("ftp", facts: ["command=USER|argument=bob|code=331|reply=password"])], &layout)
        #expect(try layout.finish().map(columns).map { $0["user"] } == ["bob"])
    }

    @Test("dhcp.log puts the messages with one number together, until nothing follows")
    func lease() throws {
        var layout = ZeekLayout()
        let common = "transaction=7|hardware=02:00:00:00:00:01"
        let none = try rows(
            [
                event("dhcp", facts: ["\(common)|type=DISCOVER|source=0.0.0.0|uid=C1|hostName=pc"]),
                event("dhcp", facts: ["\(common)|type=REQUEST|source=0.0.0.0|uid=C3|requestedAddress=10.0.0.9"], at: 2),
            ], &layout)
        #expect(none.isEmpty)
        let out = try rows([event("tls", at: 20)], &layout)
        let row = try #require(out.first)
        #expect(row["msg_types"] == "DISCOVER,REQUEST" && row["uids"] == "C1,C3" && row["duration"] == "2.000000")
        #expect(row["host_name"] == "pc" && row["requested_addr"] == "10.0.0.9" && row["client_addr"] == nil)
        #expect(row["mac"] == "02:00:00:00:00:01" && out.count == 2)
    }

    @Test("smb.log becomes three logs, and a file is logged once in three minutes")
    func shares() throws {
        var layout = ZeekLayout()
        let share: [TransactionField: String] = [.smbShare: "\\\\s\\d", .smbStatus: "0x00000000"]
        func command(_ name: String, _ facts: [String] = [], _ details: [(String, String)] = [], at second: Int = 0) -> FlowEvent {
            event("smb", facts: facts, buffers: share.merging([.smbCommand: name]) { $1 }, details: details, at: second)
        }
        let open = "action=open|name=a.txt|size=5|modified=50.0|accessed=60.0"
        func logs(_ events: [FlowEvent]) -> [String] { events.flatMap { layout.rows(for: $0) ?? [] }.map(\.log) }
        #expect(logs([command("TREE_CONNECT", [], [("share", "disk")])]) == ["smb_mapping", "smb_cmd"])
        #expect(logs([command("CREATE", [open])]) == ["smb_files", "smb_cmd"])
        #expect(logs([command("CREATE", [open], at: 60)]) == ["smb_cmd"])
        #expect(logs([command("CREATE", [open], at: 300)]) == ["smb_files", "smb_cmd"])
        #expect(logs([command("READ", ["action=read|name=a.txt"])]) == ["smb_cmd"])
        let row = try rows([command("SET_INFO", ["action=rename|name=b.txt|previousName=a.txt"])], &layout)
        #expect(row[0]["action"] == "SMB::FILE_RENAME" && row[0]["prev_name"] == "a.txt")
        #expect(row[1]["status"] == "SUCCESS" && row[1]["referenced_file.name"] == "b.txt" && row[1]["rtt"] == "0.005000")
    }

    @Test("sip.log has a line for each answer")
    func calls() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event(
                    "sip",
                    facts: [
                        "method=INVITE|uri=sip:b@x|from=<sip:a@x>;tag=1|to=<sip:b@x>|via=UDP a;branch=z|sequence=1 INVITE|contentLength=9",
                        "code=180|reason=Ringing|to=<sip:b@x>;tag=2", "code=200|reason=OK|to=<sip:b@x>;tag=2|contentLength=3",
                    ])
            ], &layout)
        #expect(out.map { $0["status_code"] } == ["180", "200"] && out.allSatisfy { $0["method"] == "INVITE" })
        #expect(out[1]["request_from"] == "<sip:a@x>" && out[1]["request_path"] == "UDP a")
        #expect(out[1]["request_body_len"] == "9" && out[1]["response_body_len"] == "3")
    }

    @Test("Directory logins hide the password, and searches have their own log")
    func directory() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event(
                    "ldap", facts: ["message=1|version=3|object=cn=a|login=simple|hasPassword=T|result=49"],
                    buffers: [.ldapOperation: "BIND"], status: .error),
                event(
                    "ldap", facts: ["message=2|base=dc=x|scope=2|aliases=0|filter=(a=b)|entries=3|result=0"],
                    buffers: [.ldapOperation: "SEARCH"]),
            ], &layout)
        #expect(out[0]["opcode"] == "bind simple" && out[0]["argument"] == "REDACTED" && out[0]["result"] == "invalid credentials")
        #expect(out[1]["scope"] == "tree" && out[1]["result_count"] == "3" && out[1]["deref_aliases"] == "never")
    }

    @Test("Kerberos times and errors")
    func tickets() throws {
        #expect(ZeekLayout.generalizedTime("19700101000000Z") == 0)
        #expect(ZeekLayout.generalizedTime("20000229120000Z") == 951_825_600)
        #expect(ZeekLayout.generalizedTime("20370913024805Z") == 2_136_422_885)
        #expect(ZeekLayout.generalizedTime("2037") == nil && ZeekLayout.generalizedTime("20371313024805Z") == nil)
        var layout = ZeekLayout()
        let login = "type=AS|client=ann|realm=X|service=krbtgt/X"
        let out = try rows(
            [
                event("krb5", facts: [login + "|error=25|errorText=NEEDED_PREAUTH"], status: .error),
                event("krb5", facts: [login + "|error=6"], status: .error), event("krb5", facts: [login + "|cipher=18"]),
            ], &layout)
        #expect(out.map { $0["success"] } == ["F", "T"] && out[0]["error_msg"] == "KDC_ERR_C_PRINCIPAL_UNKNOWN")
        #expect(out[1]["client"] == "ann/X" && out[1]["cipher"] == "aes256-cts-hmac-sha1-96")
    }

    @Test("Databases, clocks and machines")
    func services() throws {
        var layout = ZeekLayout()
        let all = try rows(
            [
                event("mysql", facts: ["command=3|argument=select 1|rows=1"]),
                event("redis", facts: ["argument=SET|argument=k|argument=v|reply=OK"]),
                event("redis", "message"),
                event("modbus", facts: ["transaction=1|unit=2|function=6", "transaction=1|unit=2|function=134|exception=2"]),
                event("ntp", facts: ["kind=time|version=4|mode=4|stratum=1|reference=GPS|referenceNumber=1196446464"]),
                event("pgsql", facts: ["frontend=simple_query|argument=x|backend=error|rows=0"], status: .error),
            ], &layout)
        #expect(all.compactMap { $0["device_type"] } == ["Known::MODBUS_MASTER", "Known::MODBUS_SLAVE"])
        let out = all.filter { $0["device_type"] == nil }
        #expect(out[0]["cmd"] == "query" && out[0]["rows"] == "0" && out[0]["success"] == "T")
        #expect(out[1]["cmd.key"] == "k" && out[1]["cmd.value"] == "v" && out[1]["reply.value"] == "OK")
        #expect(out[2]["func"] == "WRITE_SINGLE_REGISTER" && out[3]["func"] == "WRITE_SINGLE_REGISTER_EXCEPTION")
        #expect(out[3]["exception"] == "ILLEGAL_DATA_ADDRESS" && out[4]["ref_id"]?.hasPrefix("GPS") == true)
        #expect(out[5]["success"] == "F" && out[5]["rows"] == nil && out.count == 6)
    }

    @Test("radius.log has one line for each login, with its challenges")
    func radius() throws {
        var layout = ZeekLayout()
        let first = "kind=Access-Request|user=ann|station=00-10-A4-23-19-C0|connectInfo=54"
        let out = try rows(
            [
                event("radius", facts: [first, "kind=Access-Challenge|address=10.1.1.1|message=Code?"], at: 1),
                event("radius", facts: ["kind=Access-Request|user=other", "kind=Access-Accept|address=10.2.2.2"], at: 3),
                // Sent before the one that got an answer.
                event("radius", facts: [first], status: .unanswered, at: 1),
                event("radius", facts: ["kind=Access-Request|user=eve|station=555", "kind=Access-Reject"], status: .error, at: 5),
                event("radius", facts: ["kind=Accounting-Request|user=ann", "kind=Accounting-Response"], at: 6),
                event("radius", facts: ["kind=Access-Request|user=bob"], status: .unanswered, at: 7),
            ], &layout)
        #expect(out.map { $0["username"] } == ["ann", "eve"] && out.map { $0["result"] } == ["success", "failed"])
        #expect(out[0]["mac"] == "00:10:a4:23:19:c0" && out[0]["framed_addr"] == "10.1.1.1" && out[0]["reply_msg"] == "Code?")
        #expect(out[0]["ts"] == "101.000000" && out[0]["ttl"] == "2.000000" && out[0]["connect_info"] == "54")
        #expect(out[1]["mac"] == "(empty)")
        #expect(out[1]["ttl"] == nil)
        let rest = try layout.finish().map(columns)
        #expect(rest.map { $0["username"] } == ["bob"] && rest[0]["result"] == "unknown" && layout.finish().isEmpty)
    }

    @Test("snmp.log has one line for each connection, with the community")
    func snmp() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event("snmp", facts: [
                    "kind=GetRequest|version=2c|community=s3cret|bindings=2",
                    "kind=Response|version=2c|community=s3cret|bindings=2|description=Router|uptime=500",
                ], at: 10),
                event("snmp", facts: ["kind=GetBulkRequest|version=2c|community=s3cret|bindings=1"], status: .unanswered, at: 12),
                event("snmp", facts: ["kind=GetNextRequest|version=2c|community=s3cret|bindings=3"], status: .unanswered, at: 9),
                event("snmp", facts: ["kind=encrypted|version=3|community="], at: 9, uid: "C2"),
                event("snmp", facts: ["kind=Report|version=3|community=ann|bindings=1"], at: 10, uid: "C2"),
            ], &layout)
        #expect(out.isEmpty)
        let rest = try layout.finish().map(columns)
        #expect(rest.count == 2 && rest[0]["community"] == "s3cret" && rest[0]["version"] == "2c")
        #expect(rest[0]["get_requests"] == "5" && rest[0]["get_bulk_requests"] == "1" && rest[0]["get_responses"] == "2")
        #expect(rest[0]["set_requests"] == "0" && rest[0]["display_string"] == "Router" && rest[0]["up_since"] == "105.000000")
        #expect(rest[0]["ts"] == "109.000000" && rest[0]["duration"] == "3.000000")
        #expect(rest[1]["community"] == "ann" && rest[1]["get_requests"] == "0" && rest[1]["version"] == "3")
    }

    @Test("ntlm.log tells who logged in where")
    func ntlm() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event("ntlm", facts: ["user=ann|domain=CORP|serverComputer=FILES|serverDNSName=files.test|isAccepted=T"]),
                event("ntlm", facts: ["workstation=PC1"], status: .unanswered),
            ], &layout)
        #expect(out[0]["username"] == "ann" && out[0]["domainname"] == "CORP" && out[0]["success"] == "T")
        #expect(out[0]["server_dns_computer_name"] == "files.test" && out[0]["server_nb_computer_name"] == "FILES")
        #expect(out[1]["hostname"] == "PC1" && out[1]["success"] == nil && out[1]["username"] == nil)
        #expect(ZeekLayout.withNTLMFirst(["smb", "ntlm"]) == ["ntlm", "smb"])
        #expect(ZeekLayout.withNTLMFirst(["ssl", "ldap", "ntlm"]) == ["ssl", "ntlm", "ldap"])
        #expect(ZeekLayout.withNTLMFirst(["http", "ntlm"]) == ["http"] && ZeekLayout.withNTLMFirst(["dns"]) == ["dns"])
    }

    @Test("MQTT has three logs, and RFB one")
    func messages() throws {
        var layout = ZeekLayout()
        let out = try rows(
            [
                event("mqtt", facts: ["kind=connect|protocol=MQTT|version=4|clientID=me|returnCode=5"], status: .error),
                event("mqtt", facts: ["kind=connect|protocol=MQTT|version=4|clientID=me"], status: .unanswered),
                event(
                    "mqtt", facts: ["kind=connect|protocol=MQTT|version=6|clientID=|willTopic=t|returnCode=9"],
                    buffers: [.mqttPayload: "gone"]),
                event(
                    "mqtt", facts: ["kind=publish|topic=a,b|qos=2|retain=T|size=200"],
                    buffers: [.mqttPayload: String(repeating: "x", count: 200)], status: .unanswered),
                event("mqtt", facts: ["kind=subscribe|topic=a/#|topic=b|qos=1|qos=0|granted=128"], status: .error),
                event("mqtt", facts: ["kind=unsubscribe|topic=b"], status: .unanswered), event("mqtt", "PINGREQ"),
                event(
                    "rfb",
                    facts: ["clientVersion=003.003|serverVersion=003.889|security=33|auth=F|share=T|width=8|height=9"]),
                event("rfb", facts: ["serverVersion=003.008|security=2"], status: .unanswered),
            ], &layout)
        #expect(out.count == 7)
        #expect(out[0]["connect_status"] == "Refused: not authorized" && out[0]["proto_version"] == "3.1.1")
        #expect(out[1]["connect_status"] == "unknown-return-code-9" && out[1]["proto_version"] == "unknown-version-6")
        #expect(out[1]["client_id"] == "(empty)" && out[1]["will_payload"] == "gone")
        #expect(out[2]["status"] == "incomplete_qos" && out[2]["qos"] == "exactly once" && out[2]["retain"] == "T")
        #expect(out[2]["payload"]?.count == 100 && out[2]["payload_len"] == "200" && out[2]["from_client"] == "T")
        #expect(out[3]["topics"] == "a/#,b" && out[3]["qos_levels"] == "1,0" && out[3]["granted_qos_level"] == "128")
        #expect(out[4]["action"] == "MQTT::UNSUBSCRIBE" && out[4]["ack"] == "F" && out[4]["qos_levels"] == nil)
        #expect(out[5]["authentication_method"] == "RealVNC" && out[5]["server_minor_version"] == "889")
        #expect(out[5]["desktop_name"] == "(empty)" && out[5]["share_flag"] == "T" && out[5]["auth"] == "F")
        #expect(out[6]["width"] == nil && out[6]["client_major_version"] == nil)
        // Bytes that are not text.
        var row = ZeekRow(log: "rfb")
        row.set("desktop_name", bytes: [0, 0xBF, 0x41, 0x5C])
        #expect(try columns(row)["desktop_name"] == "\\x00\\xbfA\\x5c")
    }

    @Test("irc.log has the files of a talk, and hides the keys of channels")
    func talk() throws {
        var layout = ZeekLayout()
        let offer = "command=DCC|kind=SEND|size=9|nick=ann|user=a"
        let out = try rows(
            [
                event("irc", facts: ["command=NICK|value=ann"]),
                event("irc", facts: ["command=USER|value=a|nick=ann|parameter=h|parameter=s|parameter=Ann B C"]),
                event("irc", facts: ["command=JOIN|value=#x|nick=ann|user=a|hasKey=T"]),
                event("irc", facts: ["command=JOIN|value=#y|nick=ann|user=a"], at: 1), event("irc", "WHOIS bob"),
                event("irc", facts: [offer], at: 2), event("irc", facts: ["command=NICK|value=eve|nick=ann|user=a"], at: 9),
                event(
                    "irc-dcc-data", facts: ["size=9"], buffers: [.ircControlUID: "C1"], files: [file("F7", "IRC_DATA")],
                    at: 3, uid: "C2"),
                event("irc-dcc-data", files: [file("F8", "IRC_DATA")], uid: "C3"),
            ], &layout)
        #expect(out.map { $0["command"] } == ["NICK", "USER", "JOIN", "JOIN", "NICK", "DCC"])
        #expect(out[0]["nick"] == nil && out[1]["nick"] == "ann" && out[1]["addl"] == "h s AnnB C ")
        #expect(out[2]["addl"] == " with channel key: '<hidden>'" && out[3]["addl"] == "(empty)")
        let last = try #require(out.last)
        #expect(last["value"] == "#y" && last["ts"] == "102.000000" && last["uid"] == "C1" && last["fuid"] == "F7")
        #expect(last["dcc_file_size"] == "9" && last["dcc_mime_type"] == "text/plain")
    }

    @Test("files.log says what was saved")
    func savedFile() throws {
        var layout = ZeekLayout()
        var file = file("F1", "HTTP")
        (file.start, file.duration) = (.seconds(1), .milliseconds(250))
        file.saved = SavedFile(name: "HTTP-F1", bytes: 4, isCutOff: true)
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 110), offset: .seconds(10))
        let event = FileEvent(file: file, uid: "C1", time: time, client: client, server: server, transport: .tcp)
        let row = try columns(try #require(layout.rows(for: .file(event))?.first))
        #expect(row["ts"] == "101.000000" && row["duration"] == "0.250000" && row["analyzers"] == "EXTRACT")
        #expect(row["extracted"] == "HTTP-F1" && row["extracted_cutoff"] == "T" && row["extracted_size"] == "4")
    }

    @Test("Messages that nothing answers are in the logs of Zeek's layout only", arguments: LogLayout.allCases)
    func minorTransactions(layout: LogLayout) throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("zeek-minor-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let logs = LogSet(
            directory: folder.path, evePath: folder.appendingPathComponent("eve.json").path, layout: layout)
        #expect(logs.wantsMinorTransactions == (layout == .zeek))
        logs.handle(event("mysql", "QUIT", facts: ["command=1"], isMinor: true))
        logs.close()
        #expect(logs.totals.eve == 0)
        if layout == .zeek { #expect(logs.totals.protocols["mysql"] == 1) }
    }
}
