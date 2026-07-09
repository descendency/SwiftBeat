import Foundation
import Testing

@testable import SwiftBeatDetect
import SwiftBeatCore

/// Phase 21: `tls.cert_*` sticky buffers.
@Suite("Certificate rule matching")
struct CertRuleTests {
    @Test("tls.cert_subject and friends parse as sticky buffers")
    func parsing() throws {
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (msg:"suspect CA"; tls.cert_issuer; content:"Bogus CA"; tls.cert_serial; content:"fa23"; sid:1;)"#
        )
        #expect(rule.contentMatches.map(\.buffer) == [.certIssuer, .certSerial])
    }

    @Test("A tls.cert_subject rule fires on the matching certificate")
    func matching() throws {
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (msg:"bad cert"; tls.cert_subject; content:"CN=evil.example"; sid:2;)"#
        )
        let engine = DetectionEngine(rules: [rule])

        func transaction(subject: String) -> InspectableTransaction {
            InspectableTransaction(
                proto: .tls,
                transport: "tcp",
                clientAddress: "10.0.0.2", clientPort: 51000,
                serverAddress: "93.184.216.34", serverPort: 443,
                buffers: [.certSubject: Array(subject.utf8)]
            )
        }

        let hit = engine.inspect(
            transaction(subject: "C=US, CN=evil.example"), at: Date()
        )
        #expect(hit.map(\.sid) == [2])

        let miss = engine.inspect(
            transaction(subject: "C=US, CN=good.example"), at: Date()
        )
        #expect(miss.isEmpty)
    }
}
