import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

/// Phase 24: dsize, ttl, tcp.flags, urilen, and pcre.
@Suite("Payload keywords")
struct PayloadKeywordTests {
    private func engine(_ ruleLines: String) -> DetectionEngine {
        DetectionEngine(rules: RuleSet.parse(text: ruleLines).rules)
    }

    private func packet(
        payload: String = "",
        ttl: UInt8? = nil,
        flags: TCPFlags? = nil,
        transport: PacketInspection.Transport = .tcp
    ) -> PacketInspection {
        PacketInspection(
            sourceAddress: "10.0.0.2", destinationAddress: "203.0.113.5",
            sourceIPv4: PacketInspection.parseIPv4("10.0.0.2"),
            destinationIPv4: PacketInspection.parseIPv4("203.0.113.5"),
            transport: transport,
            sourcePort: 50000, destinationPort: 80,
            payload: Data(payload.utf8),
            ipTTL: ttl, tcpFlags: flags
        )
    }

    private func httpTx(uri: String, method: String = "GET") -> InspectableTransaction {
        InspectableTransaction(
            proto: .http, transport: "tcp",
            clientAddress: "10.0.0.2", clientPort: 50000,
            serverAddress: "203.0.113.5", serverPort: 80,
            buffers: [.httpUri: Array(uri.utf8), .httpMethod: Array(method.utf8)]
        )
    }

    // MARK: dsize

    @Test("dsize matches the payload byte length")
    func dsize() {
        let e = engine(#"alert tcp any any -> any any (msg:"big"; dsize:>10; sid:1;)"#)
        #expect(e.stats.packetRules == 1)
        #expect(e.inspect(packet(payload: "0123456789ABC")).count == 1)
        #expect(e.inspect(packet(payload: "short")).isEmpty)
    }

    @Test("dsize supports the exclusive range form")
    func dsizeRange() {
        let e = engine(#"alert tcp any any -> any any (msg:"mid"; dsize:4<>8; sid:1;)"#)
        #expect(e.inspect(packet(payload: "12345")).count == 1)   // 5, inside
        #expect(e.inspect(packet(payload: "1234")).isEmpty)       // 4, exclusive
        #expect(e.inspect(packet(payload: "12345678")).isEmpty)   // 8, exclusive
    }

    @Test("Numeric tests support <=, >=, and ! negation")
    func numericExtraOperators() {
        let le = engine(#"alert tcp any any -> any any (msg:"le"; dsize:<=5; sid:1;)"#)
        #expect(le.inspect(packet(payload: "12345")).count == 1)
        #expect(le.inspect(packet(payload: "123456")).isEmpty)

        let ge = engine(#"alert ip any any -> any any (msg:"ge"; ttl:>=64; sid:2;)"#)
        #expect(ge.inspect(packet(ttl: 64)).count == 1)
        #expect(ge.inspect(packet(ttl: 63)).isEmpty)

        let ne = engine(#"alert tcp any any -> any any (msg:"nonempty"; dsize:!0; sid:3;)"#)
        #expect(ne.inspect(packet(payload: "x")).count == 1)
        #expect(ne.inspect(packet(payload: "")).isEmpty)
    }

    // MARK: ttl

    @Test("ttl matches the IP time-to-live")
    func ttl() {
        let e = engine(#"alert ip any any -> any any (msg:"low ttl"; ttl:<5; sid:1;)"#)
        #expect(e.inspect(packet(ttl: 3)).count == 1)
        #expect(e.inspect(packet(ttl: 64)).isEmpty)
        // A packet with no TTL field can't satisfy the constraint.
        #expect(e.inspect(packet(ttl: nil)).isEmpty)
    }

    // MARK: tcp.flags

    @Test("flags matches an exact flag set")
    func flagsExact() {
        let e = engine(#"alert tcp any any -> any any (msg:"syn only"; flags:S; sid:1;)"#)
        #expect(e.inspect(packet(flags: [.syn])).count == 1)
        #expect(e.inspect(packet(flags: [.syn, .ack])).isEmpty)  // exact: extra ACK rejects
    }

    @Test("flags '+' allows extra bits; '!' negates; ',mask' ignores")
    func flagsModifiers() {
        let plus = engine(#"alert tcp any any -> any any (msg:"syn+"; flags:+S; sid:1;)"#)
        #expect(plus.inspect(packet(flags: [.syn, .ack])).count == 1)  // SYN set, others allowed

        let not = engine(#"alert tcp any any -> any any (msg:"no rst"; flags:!R; sid:2;)"#)
        #expect(not.inspect(packet(flags: [.syn, .ack])).count == 1)
        #expect(not.inspect(packet(flags: [.rst])).isEmpty)

        // SYN,ACK exactly, ignoring the CWR/ECE congestion bits.
        let masked = engine(#"alert tcp any any -> any any (msg:"sa"; flags:SA,CE; sid:3;)"#)
        #expect(masked.inspect(packet(flags: [.syn, .ack, .cwr])).count == 1)
        #expect(masked.inspect(packet(flags: [.syn, .ack, .rst])).isEmpty)
    }

    // MARK: urilen

    @Test("urilen matches the http.uri length")
    func urilen() {
        let e = engine(#"alert http any any -> any any (msg:"long uri"; http.uri; urilen:>8; sid:1;)"#)
        #expect(e.stats.transactionRules == 1)
        #expect(e.inspect(httpTx(uri: "/a/very/long/path"), at: Date()).count == 1)
        #expect(e.inspect(httpTx(uri: "/short"), at: Date()).isEmpty)
    }

    // MARK: pcre

    @Test("pcre matches a regex against the payload")
    func pcrePayload() {
        let e = engine(##"alert tcp any any -> any any (msg:"digits"; pcre:"/[0-9]{4,}/"; sid:1;)"##)
        #expect(e.stats.packetRules == 1)
        #expect(e.inspect(packet(payload: "id=12345")).count == 1)
        #expect(e.inspect(packet(payload: "id=42")).isEmpty)
    }

    @Test("pcre honors the case-insensitive flag and the U buffer selector")
    func pcreModifiers() {
        // 'i' flag: case-insensitive on the http.uri buffer via 'U'.
        let e = engine(##"alert http any any -> any any (msg:"admin"; pcre:"/ADMIN/Ui"; sid:1;)"##)
        #expect(e.stats.transactionRules == 1)
        #expect(e.inspect(httpTx(uri: "/wp-admin/index"), at: Date()).count == 1)
        #expect(e.inspect(httpTx(uri: "/public/home"), at: Date()).isEmpty)
    }

    @Test("A negated pcre fires when the pattern is absent")
    func pcreNegated() {
        let e = engine(##"alert tcp any any -> any any (msg:"not html"; content:"GET"; pcre:!"/html/"; sid:1;)"##)
        #expect(e.inspect(packet(payload: "GET /data.json")).count == 1)
        #expect(e.inspect(packet(payload: "GET /index.html")).isEmpty)
    }

    @Test("An unsupported pcre modifier defers the rule")
    func pcreUnsupportedModifierDefers() {
        // 'R' (relative) needs a content cursor we don't thread yet.
        let e = engine(##"alert tcp any any -> any any (msg:"rel"; content:"a"; pcre:"/b/R"; sid:1;)"##)
        #expect(e.stats.deferredForKeyword == 1)
        #expect(e.inspect(packet(payload: "ab")).isEmpty)
    }

    // MARK: routing

    @Test("A packet-only keyword on an app-layer rule is deferred")
    func packetOnlyOnAppLayerDefers() {
        // dsize can't be evaluated on a completed transaction.
        let e = engine(#"alert http any any -> any any (msg:"x"; http.uri; content:"/a"; dsize:>10; sid:1;)"#)
        #expect(e.stats.deferredForKeyword == 1)
        #expect(e.stats.transactionRules == 0)
    }
}
