import Foundation
import SwiftBeatCore
import SwiftFlowCore
import Testing
@testable import SwiftBeatDetect

/// One connection, inspected on every path as `ids` does it.
private final class Session {
    let engine: DetectionEngine
    let streams: StreamInspector
    let flowbits = FlowbitStore()
    let id: TCPConnectionID
    let transport: PacketInspection.Transport

    init(_ rules: String, port: UInt16 = 80, transport: PacketInspection.Transport = .tcp) throws {
        engine = DetectionEngine(rules: RuleSet.parse(text: rules).rules)
        streams = engine.makeStreamInspector()
        self.transport = transport
        id = TCPConnectionID(
            client: FlowEndpoint(address: try #require(IPAddress("10.0.0.2")), port: 50000),
            server: FlowEndpoint(address: try #require(IPAddress("203.0.113.5")), port: port))
        if transport == .tcp { _ = stream(.opened(id)) }
    }

    private func stream(_ event: TCPStreamEvent) -> [Int] {
        streams.inspect(event, at: Date(timeIntervalSince1970: 1), flowbits: flowbits).map(\.sid)
    }

    func send(_ text: String, _ direction: StreamDirection = .clientToServer) -> [Int] {
        let (from, to) = direction == .clientToServer ? (id.client, id.server) : (id.server, id.client)
        let packet = PacketInspection(
            sourceAddress: from.address.description, destinationAddress: to.address.description,
            sourceIPv4: PacketInspection.parseIPv4(from.address.description),
            destinationIPv4: PacketInspection.parseIPv4(to.address.description),
            isIPv6: false, transport: transport,
            sourcePort: from.port, destinationPort: to.port, payload: Data(text.utf8))
        let alerts = engine.inspect(packet, flowbits: flowbits).map(\.sid)
        return transport == .tcp ? alerts + stream(.data(id, direction, Data(text.utf8))) : alerts
    }

    func complete(_ type: String, _ fields: [TransactionField: String] = [:]) throws -> [Alert] {
        let event = TransactionEvent(
            type: type, transport: transport == .tcp ? "tcp" : "udp",
            client: Endpoint(address: id.client.address.description, port: id.client.port),
            server: Endpoint(address: id.server.address.description, port: id.server.port),
            startSeconds: 0, durationMilliseconds: nil, status: .ok, query: nil, response: nil, bytesOut: 0,
            bytesIn: 0, inspectionFields: fields.mapValues { Array($0.utf8) })
        return engine.inspect(try #require(InspectableTransaction(event: event)), at: Date(), flowbits: flowbits)
    }
}

@Suite("Pass rules")
struct PassRuleTests {
    private let evil = #"alert tcp any any -> any any (msg:"evil"; content:"evil"; sid:1;)"#

    @Test("A pass rule never alerts, whatever its place in the file")
    func neverAlerts() throws {
        for rules in [
            evil + "\n" + #"pass tcp any any -> any 80 (msg:"ok"; sid:2;)"#,
            #"pass tcp any any -> any 80 (msg:"ok"; sid:2;)"# + "\n" + evil,
        ] {
            let session = try Session(rules)
            #expect(session.engine.stats.passRules == 1)
            #expect(session.send("evil") == [])
        }
        let other = try Session(evil + "\n" + #"pass tcp any any -> any 81 (sid:2;)"#)
        #expect(other.send("evil") == [1])
    }

    @Test("Works without a store for flows")
    func withoutStore() {
        let engine = DetectionEngine(rules: RuleSet.parse(text: evil + "\npass ip 10.0.0.2 any -> any any (sid:2;)").rules)
        func alerts(from source: String) -> Int {
            engine.inspect(PacketInspection(
                sourceAddress: source, destinationAddress: "203.0.113.5", sourceIPv4: PacketInspection.parseIPv4(source),
                destinationIPv4: PacketInspection.parseIPv4("203.0.113.5"), isIPv6: false, transport: .tcp,
                sourcePort: 5, destinationPort: 80, payload: Data("evil".utf8))).count
        }
        #expect(alerts(from: "10.0.0.2") == 0)
        #expect(alerts(from: "10.0.0.3") == 1)
    }

    @Test("Ports alone pass the packet, addresses alone and TCP content pass the connection")
    func scope() throws {
        // The answer comes from port 80, and no pass rule is about that.
        let ports = try Session(evil + "\n" + #"pass tcp any any -> any 80 (sid:2;)"#)
        #expect(ports.send("evil") == [])
        #expect(ports.send("evil", .serverToClient) == [1])

        let addresses = try Session(evil + "\n" + #"pass ip 10.0.0.2 any -> any any (sid:2;)"#)
        #expect(addresses.send("evil") == [])
        #expect(addresses.send("evil", .serverToClient) == [])

        let content = try Session(evil + "\n" + #"pass tcp any any -> any any (content:"friend"; sid:2;)"#)
        #expect(content.send("evil") == [1])
        #expect(content.send("friend evil") == [])
        #expect(content.send("evil") == [])
        #expect(content.send("evil", .serverToClient) == [])
    }

    @Test("Content of a datagram passes only that datagram")
    func datagram() throws {
        let rules = #"alert udp any any -> any any (content:"evil"; sid:1;)"# + "\n"
            + #"pass udp any any -> any any (content:"friend"; sid:2;)"#
        let session = try Session(rules, transport: .udp)
        #expect(session.send("friend evil") == [])
        #expect(session.send("evil") == [1])
    }

    @Test("Pass content split across segments")
    func split() throws {
        let session = try Session(evil + "\n" + #"pass tcp any any -> any any (content:"friend"; sid:2;)"#)
        #expect(session.send("fri") == [])
        #expect(session.send("end") == [])
        #expect(session.send("ev") == [])
        #expect(session.send("il") == [])
    }

    @Test("A field of a request passes the connection")
    func transaction() throws {
        let rules = evil + "\n" + #"alert http any any -> any any (http.uri; content:"admin"; sid:3;)"#
            + "\n" + #"pass http any any -> any any (http.host; content:"good.example"; sid:2;)"#
        let passed = try Session(rules)
        #expect(try passed.complete("http", [.httpUri: "/admin", .httpHost: "good.example"]).isEmpty)
        #expect(try passed.complete("http", [.httpUri: "/admin", .httpHost: "bad.example"]).isEmpty)
        #expect(passed.send("evil") == [])
        let other = try Session(rules)
        #expect(try other.complete("http", [.httpUri: "/admin", .httpHost: "bad.example"]).map(\.sid) == [3])
    }

    @Test("A passed packet passes the transaction that it completes")
    func packetOfTransaction() throws {
        let session = try Session(
            #"alert http any any -> any any (http.uri; content:"admin"; sid:3;)"# + "\n"
                + "pass tcp any any -> any 80 (sid:2;)")
        #expect(session.send("GET /admin") == [])
        #expect(try session.complete("http", [.httpUri: "/admin"]).isEmpty)
    }

    @Test("flowbits of a passed packet stay unset")
    func flowbits() throws {
        let session = try Session(
            #"alert tcp any any -> any any (content:"login"; flowbits:set,in; flowbits:noalert; sid:1;)"# + "\n"
                + #"alert tcp any any -> any any (content:"drop"; flowbits:isset,in; sid:2;)"# + "\n"
                + "pass tcp any any -> any 80 (sid:3;)")
        #expect(session.send("login") == [])
        #expect(session.send("drop", .serverToClient) == [])
    }
}

@Suite("Rules for application protocols")
struct ApplicationProtocolRuleTests {
    private let ssh: [TransactionField: String] = [
        .sshClientVersion: "SSH-2.0-paramiko_3.4.0", .sshServerVersion: "SSH-2.0-OpenSSH_9.6 Ubuntu-3",
        .sshHassh: "aaaa", .sshHasshServer: "bbbb",
    ]

    @Test("The protocol of each event", arguments: [
        ("ssh", "ssh"), ("ssh-auth", "ssh"), ("smb", "smb"), ("smtp", "smtp"), ("krb5", "kerberos"), ("mysql", "mysql"),
        ("pgsql", "postgresql"), ("ftp", "ftp"), ("ldap", "ldap"), ("redis", "redis"), ("imap", "imap"),
        ("pop3", "pop3"), ("sip", "sip"), ("http2", "http"),
    ])
    func protocols(event: String, rule: String) throws {
        let session = try Session("alert \(rule) any any -> any any (msg:\"seen\"; sid:1;)")
        #expect(session.engine.stats.inactiveRules == 0)
        #expect(try session.complete(event).map(\.sid) == [1])
        let other = try Session("alert \(rule) any any -> any any (msg:\"seen\"; sid:1;)")
        #expect(try other.complete("dns").isEmpty)
    }

    @Test("A rule that names only the protocol alerts once for a connection")
    func once() throws {
        let session = try Session("alert smb any any -> any 445 (sid:1;)", port: 445)
        #expect(try session.complete("smb").map(\.sid) == [1])
        #expect(try session.complete("smb").isEmpty)
    }

    @Test("The direction of a packet is that of its connection", arguments: [true, false])
    func packetDirection(isFromClient: Bool) {
        let engine = DetectionEngine(rules: RuleSet.parse(text: """
            alert tcp any any -> any any (flow:to_server; content:"x"; sid:1;)
            alert tcp any any -> any any (flow:established,to_client; content:"x"; sid:2;)
            """).rules)
        let packet = PacketInspection(
            sourceAddress: "10.0.0.2", destinationAddress: "203.0.113.5", transport: .tcp, sourcePort: 1,
            destinationPort: 2, payload: Data("x".utf8), isFromClient: isFromClient)
        #expect(engine.inspect(packet).map(\.sid) == [isFromClient ? 1 : 2])
    }

    @Test("SSH software and version, of either side")
    func sshBuffers() throws {
        func alerts(_ options: String) throws -> [Alert] {
            try Session("alert ssh any any -> any any (\(options) sid:1;)", port: 22).complete("ssh", ssh)
        }
        #expect(try alerts(#"ssh.software; content:"paramiko_3.4.0";"#).first?.sourceAddress == "10.0.0.2")
        #expect(try alerts(#"ssh.software; content:"OpenSSH_9.6";"#).first?.sourceAddress == "203.0.113.5")
        #expect(try alerts(#"flow:to_server; ssh.software; content:"OpenSSH";"#).isEmpty)
        #expect(try alerts(#"flow:to_client; ssh.software; content:"OpenSSH";"#).count == 1)
        #expect(try alerts(#"ssh.proto; content:"2.0";"#).count == 1)
        #expect(try alerts(#"ssh.hassh; content:"aaaa";"#).count == 1)
        #expect(try alerts(#"ssh.hassh.server; content:"bbbb";"#).count == 1)
    }

    @Test("smb.share is the share that a client connects to")
    func smbShare() throws {
        let rule = #"alert smb any any -> any any (smb.share; content:"ADMIN$"; sid:1;)"#
        let connect = try Session(rule, port: 445)
        #expect(try connect.complete("smb", [.smbCommand: "TREE_CONNECT", .smbShare: #"\\srv\ADMIN$"#]).count == 1)
        let read = try Session(rule, port: 445)
        #expect(try read.complete("smb", [.smbCommand: "READ", .smbShare: #"\\srv\ADMIN$"#]).isEmpty)
    }

    @Test("flow:to_client matches what the server sent")
    func answers() throws {
        func alerts(_ flow: String) throws -> [Alert] {
            try Session("alert http any any -> any any (flow:\(flow); http.response_body; content:\"secret\"; sid:1;)")
                .complete("http", [.httpUri: "/", .httpResponseBody: "a secret"])
        }
        #expect(try alerts("established,to_client").first?.sourceAddress == "203.0.113.5")
        #expect(try alerts("established,from_server").count == 1)
        let request = try Session(#"alert http any any -> any any (flow:to_client; http.uri; content:"/"; sid:1;)"#)
        #expect(try request.complete("http", [.httpUri: "/"]).isEmpty)
    }

    @Test("Payload content waits until the protocol is known")
    func payload() throws {
        let rule = #"alert smb any any -> any any (content:"PIPE"; sid:1;)"#
        let session = try Session(rule, port: 445)
        #expect(session.engine.stats.inactiveRules == 0)
        #expect(session.send("x PIPE") == [])
        #expect(try session.complete("smb").map(\.sid) == [1])
        #expect(session.send("PIPE") == [1])
        #expect(try session.complete("smb").isEmpty)

        let other = try Session(rule, port: 445)
        #expect(other.send("x PIPE") == [])
        #expect(try other.complete("http").isEmpty)
        #expect(other.send("x PIPE") == [])
    }

    @Test("Rules that cannot match are counted")
    func unsupported() {
        let engine = DetectionEngine(rules: RuleSet.parse(text: """
            alert doh2 any any -> any any (msg:"no such analyzer"; sid:1;)
            alert http any any -> any any (content:"raw"; http.uri; content:"/"; sid:2;)
            alert ssh any any -> any any (msg:"fine"; sid:3;)
            """).rules)
        #expect(engine.stats.skippedProtocol == 1)
        #expect(engine.stats.deferredForKeyword == 1)
        #expect(engine.stats.inactiveRules == 2)
    }
}
