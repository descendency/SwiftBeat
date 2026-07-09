import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

/// Phase 26: rules matching on the extended HTTP buffers.
@Suite("HTTP buffer rules")
struct HttpBufferRuleTests {
    private func engine(_ ruleLines: String) -> DetectionEngine {
        DetectionEngine(rules: RuleSet.parse(text: ruleLines).rules)
    }

    private func tx(_ buffers: [BufferKind: [UInt8]]) -> InspectableTransaction {
        InspectableTransaction(
            proto: .http, transport: "tcp",
            clientAddress: "10.0.0.2", clientPort: 50000,
            serverAddress: "203.0.113.5", serverPort: 80,
            buffers: buffers
        )
    }

    @Test("http.header content matches a header line")
    func header() {
        let e = engine(
            #"alert http any any -> any any (msg:"scanner UA"; http.header; content:"User-Agent: sqlmap"; sid:1;)"#
        )
        #expect(e.stats.transactionRules == 1)
        let hit = tx([.httpHeader: Array("Host: a\r\nUser-Agent: sqlmap/1.7\r\n".utf8)])
        #expect(e.inspect(hit, at: Date()).map(\.sid) == [1])
        let miss = tx([.httpHeader: Array("Host: a\r\nUser-Agent: curl/8\r\n".utf8)])
        #expect(e.inspect(miss, at: Date()).isEmpty)
    }

    @Test("http.cookie content matches the cookie value")
    func cookie() {
        let e = engine(
            #"alert http any any -> any any (msg:"admin cookie"; http.cookie; content:"role=admin"; sid:1;)"#
        )
        #expect(e.inspect(tx([.httpCookie: Array("role=admin; sid=x".utf8)]), at: Date()).count == 1)
    }

    @Test("http.request_body and http.stat_code match")
    func bodyAndStatus() {
        let bodyRule = engine(
            #"alert http any any -> any any (msg:"upload"; http.request_body; content:"<?php"; sid:1;)"#
        )
        #expect(bodyRule.inspect(tx([.httpRequestBody: Array("<?php system($_GET".utf8)]), at: Date()).count == 1)

        let statRule = engine(
            #"alert http any any -> any any (msg:"server error"; http.stat_code; content:"500"; sid:2;)"#
        )
        #expect(statRule.inspect(tx([.httpStatus: Array("500".utf8)]), at: Date()).count == 1)
    }

    @Test("http.response_body content matches")
    func responseBody() {
        let e = engine(
            #"alert http any any -> any any (msg:"leaked key"; http.response_body; content:"BEGIN PRIVATE KEY"; sid:1;)"#
        )
        let hit = tx([.httpResponseBody: Array("-----BEGIN PRIVATE KEY-----".utf8)])
        #expect(e.inspect(hit, at: Date()).map(\.sid) == [1])
    }
}
