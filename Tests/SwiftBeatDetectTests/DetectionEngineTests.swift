import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

@Suite("Detection engine")
struct DetectionEngineTests {
    private func packet(
        src: String = "192.168.1.10", srcPort: UInt16? = 50000,
        dst: String = "203.0.113.5", dstPort: UInt16? = 80,
        transport: PacketInspection.Transport = .tcp,
        payload: String = ""
    ) -> PacketInspection {
        PacketInspection(
            sourceAddress: src,
            destinationAddress: dst,
            sourceIPv4: PacketInspection.parseIPv4(src),
            destinationIPv4: PacketInspection.parseIPv4(dst),
            isIPv6: false,
            transport: transport,
            sourcePort: srcPort,
            destinationPort: dstPort,
            payload: Data(payload.utf8)
        )
    }

    private func engine(_ ruleLines: String) -> DetectionEngine {
        DetectionEngine(rules: RuleSet.parse(text: ruleLines).rules)
    }

    @Test("A header-only rule still fires on a matching packet")
    func headerOnlyFires() {
        let e = engine(#"alert tcp $HOME_NET any -> $EXTERNAL_NET 22 (msg:"SSH out"; sid:1;)"#)
        let alerts = e.inspect(packet(dstPort: 22))
        #expect(alerts.count == 1)
        #expect(alerts.first?.sid == 1)
    }

    @Test("A payload content rule fires only when the payload matches")
    func payloadContent() {
        let e = engine(#"alert tcp any any -> any any (msg:"evil"; content:"malware"; sid:2;)"#)
        #expect(e.stats.packetRules == 1)
        #expect(e.inspect(packet(payload: "GET /malware.exe")).count == 1)
        #expect(e.inspect(packet(payload: "GET /index.html")).isEmpty)
    }

    @Test("The prefilter selects the right rule among many decoys")
    func prefilterAmongDecoys() {
        let e = engine("""
            alert tcp any any -> any any (msg:"a"; content:"alpha"; sid:10;)
            alert tcp any any -> any any (msg:"b"; content:"bravo"; sid:11;)
            alert tcp any any -> any any (msg:"c"; content:"charlie"; sid:12;)
            alert tcp any any -> any 22 (msg:"hdr"; sid:13;)
            """)
        #expect(e.stats.fastPatternRules == 3)  // three content rules; the header-only one is unconditional
        let alerts = e.inspect(packet(dstPort: 80, payload: "here comes bravo now"))
        #expect(alerts.map(\.sid) == [11])  // only the matching content rule; header rule needs port 22
    }

    @Test("A header-only rule fires regardless of payload (unconditional candidate)")
    func unconditionalStillFires() {
        let e = engine("""
            alert tcp any any -> any any (msg:"content"; content:"needle"; sid:20;)
            alert tcp $HOME_NET any -> $EXTERNAL_NET 22 (msg:"ssh"; sid:21;)
            """)
        let alerts = e.inspect(packet(dstPort: 22, payload: "no match in here"))
        #expect(alerts.map(\.sid) == [21])
    }

    @Test("nocase content matches case-insensitively")
    func nocaseContent() {
        let e = engine(#"alert tcp any any -> any any (content:"SELECT"; nocase; sid:3;)"#)
        #expect(e.inspect(packet(payload: "id=1 union select *")).count == 1)
        #expect(e.inspect(packet(payload: "no keyword here")).isEmpty)
    }

    @Test("A rule with an uninterpreted keyword is deferred")
    func keywordDeferred() {
        let e = engine(#"alert tcp any any -> any 22 (msg:"x"; byte_test:4,>,1,0; sid:4;)"#)
        #expect(e.stats.deferredForKeyword == 1)
        #expect(e.inspect(packet(dstPort: 22)).isEmpty)
    }

    @Test("App-layer rules are routed to the transaction path")
    func appLayerIsTransaction() {
        let e = engine(#"alert http any any -> any any (msg:"x"; http.uri; content:"/a"; sid:5;)"#)
        #expect(e.stats.transactionRules == 1)
        #expect(e.stats.packetRules == 0)
    }

    @Test("A payload rule with an app-layer buffer becomes a transaction rule")
    func mixedBufferIsTransaction() {
        let e = engine(#"alert tcp any any -> any any (http.uri; content:"/a"; sid:6;)"#)
        #expect(e.stats.transactionRules == 1)
        #expect(e.stats.packetRules == 0)
    }

    @Test("Protocol bucketing routes packets to the right rules")
    func bucketing() {
        let e = engine("""
        alert tcp any any -> any 22 (msg:"tcp"; sid:10;)
        alert udp any any -> any 53 (msg:"udp"; sid:11;)
        alert ip any any -> any any (msg:"ip"; sid:12;)
        """)
        #expect(Set(e.inspect(packet(dstPort: 22, transport: .tcp)).map(\.sid)) == [10, 12])
        #expect(Set(e.inspect(packet(dstPort: 53, transport: .udp)).map(\.sid)) == [11, 12])
    }

    // MARK: Transaction path

    private func httpTransaction(uri: String, host: String = "example.com") -> InspectableTransaction {
        InspectableTransaction(
            proto: .http, transport: "tcp",
            clientAddress: "192.168.1.10", clientPort: 50000,
            serverAddress: "203.0.113.5", serverPort: 80,
            buffers: [.httpUri: Array(uri.utf8), .httpHost: Array(host.utf8)]
        )
    }

    @Test("An http.uri content rule fires on a matching transaction")
    func httpUriMatch() {
        let e = engine(#"alert http any any -> any any (msg:"admin"; http.uri; content:"/admin"; nocase; sid:20;)"#)
        let now = Date()
        #expect(e.inspect(httpTransaction(uri: "/admin/login"), at: now).count == 1)
        #expect(e.inspect(httpTransaction(uri: "/index.html"), at: now).isEmpty)
    }

    @Test("Content on an absent buffer does not match")
    func absentBuffer() {
        let e = engine(#"alert http any any -> any any (http.user_agent; content:"sqlmap"; sid:21;)"#)
        // Transaction has uri/host but no user_agent buffer.
        #expect(e.inspect(httpTransaction(uri: "/x"), at: Date()).isEmpty)
    }

    @Test("A dns.query rule fires on a matching DNS transaction")
    func dnsQueryMatch() {
        let e = engine(#"alert dns any any -> any any (msg:"bad"; dns.query; content:"evil.example"; nocase; sid:22;)"#)
        let tx = InspectableTransaction(
            proto: .dns, transport: "udp",
            clientAddress: "192.168.1.10", clientPort: 40000,
            serverAddress: "8.8.8.8", serverPort: 53,
            buffers: [.dnsQuery: Array("evil.example.com".utf8)]
        )
        #expect(e.inspect(tx, at: Date()).count == 1)
    }

    @Test("Transaction header still constrains the match")
    func transactionHeader() {
        // Rule requires destination in HOME_NET, but the server is external.
        let e = engine(#"alert http any any -> $HOME_NET any (http.uri; content:"/a"; sid:23;)"#)
        #expect(e.inspect(httpTransaction(uri: "/a"), at: Date()).isEmpty)
    }

    // MARK: Event → transaction mapping (Phase 9b)

    @Test("A TransactionEvent maps to a transaction and fires a content rule")
    func eventMapping() {
        let e = engine(#"alert http any any -> any any (msg:"admin"; http.uri; content:"/admin"; sid:30;)"#)
        let event = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "192.168.1.10", port: 50000),
            server: Endpoint(address: "203.0.113.5", port: 80),
            startSeconds: 0, durationMilliseconds: nil, status: .ok,
            query: "GET /admin", response: "200",
            bytesOut: 10, bytesIn: 20,
            inspectionFields: [.httpUri: Array("/admin/login".utf8)]
        )
        let tx = InspectableTransaction(event: event)
        #expect(tx != nil)
        if let tx { #expect(e.inspect(tx, at: Date()).count == 1) }
    }

    @Test("A non-app-layer event does not map to a transaction")
    func eventMappingRejectsOther() {
        let event = TransactionEvent(
            type: "other", transport: "tcp",
            client: Endpoint(address: "10.0.0.1", port: 1),
            server: Endpoint(address: "10.0.0.2", port: 2),
            startSeconds: 0, durationMilliseconds: nil, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0
        )
        #expect(InspectableTransaction(event: event) == nil)
    }

    // MARK: Flow enforcement (Phase 10b)

    private func httpTx(uri: String, toServer: Bool) -> InspectableTransaction {
        InspectableTransaction(
            proto: .http, transport: "tcp",
            clientAddress: "192.168.1.10", clientPort: 50000,
            serverAddress: "203.0.113.5", serverPort: 80,
            toServer: toServer,
            buffers: [.httpUri: Array(uri.utf8)]
        )
    }

    @Test("A to_server transaction rule fires only on client→server data")
    func flowToServerTransaction() {
        let e = engine(#"alert http any any -> any any (flow:to_server; http.uri; content:"/a"; sid:40;)"#)
        #expect(e.inspect(httpTx(uri: "/a", toServer: true), at: Date()).count == 1)
        #expect(e.inspect(httpTx(uri: "/a", toServer: false), at: Date()).isEmpty)
    }

    @Test("A to_client transaction rule fires only on server→client data")
    func flowToClientTransaction() {
        let e = engine(#"alert http any any -> any any (flow:to_client; http.uri; content:"/a"; sid:41;)"#)
        #expect(e.inspect(httpTx(uri: "/a", toServer: false), at: Date()).count == 1)
        #expect(e.inspect(httpTx(uri: "/a", toServer: true), at: Date()).isEmpty)
    }

    @Test("established is satisfied by a completed transaction")
    func flowEstablishedTransaction() {
        let e = engine(#"alert http any any -> any any (flow:established,to_server; http.uri; content:"/a"; sid:42;)"#)
        #expect(e.inspect(httpTx(uri: "/a", toServer: true), at: Date()).count == 1)
    }

    @Test("A to_server packet rule fires on a forward match")
    func flowToServerPacket() {
        let e = engine(#"alert tcp $HOME_NET any -> $EXTERNAL_NET 22 (flow:to_server; sid:43;)"#)
        #expect(e.inspect(packet(src: "192.168.1.10", dst: "203.0.113.5", dstPort: 22)).count == 1)
    }

    @Test("A to_client rule on a <> header fires only on the reversed orientation")
    func flowToClientPacket() {
        let e = engine(#"alert tcp $HOME_NET any <> $EXTERNAL_NET 22 (flow:to_client; content:"x"; sid:44;)"#)
        // Client→server (forward orientation) → to_client fails.
        #expect(e.inspect(packet(
            src: "192.168.1.10", srcPort: 40000, dst: "203.0.113.5", dstPort: 22, payload: "x"
        )).isEmpty)
        // Server→client (reversed orientation) → to_client satisfied.
        #expect(e.inspect(packet(
            src: "203.0.113.5", srcPort: 22, dst: "192.168.1.10", dstPort: 40000, payload: "x"
        )).count == 1)
    }

    @Test("Unknown sticky buffers and dotted keywords with values defer safely")
    func unknownBuffersAndDottedKeywordsDefer() {
        let e = engine("""
            alert tls any any -> any any (msg:"old tls"; tls.version:1.0; sid:50;)
            alert http any any -> any any (msg:"negated unknown"; http.protocol; content:!"HTTP/1.1"; sid:51;)
            alert http any any -> any any (msg:"file_data"; file_data; content:!"ok"; sid:52;)
            """)
        #expect(e.stats.deferredForKeyword == 3)
        #expect(e.stats.transactionRules == 0)
        #expect(e.inspect(httpTransaction(uri: "/"), at: Date()).isEmpty)
    }

    @Test("Duplicate SIDs with distinct pcre patterns do not overwrite each other")
    func duplicateSidPcreIsolation() {
        let e = engine(##"""
            alert tcp any any -> any any (msg:"alpha"; pcre:"/alpha/"; sid:99;)
            alert tcp any any -> any any (msg:"beta"; pcre:"/beta/"; sid:99;)
            """##)
        let alphaAlerts = e.inspect(packet(payload: "hello alpha"))
        #expect(alphaAlerts.map(\.message) == ["alpha"])
        let betaAlerts = e.inspect(packet(payload: "hello beta"))
        #expect(betaAlerts.map(\.message) == ["beta"])
    }
}
