import Foundation
import Testing

@testable import SwiftBeatDetect
import SwiftBeatCore

/// Phase 20: `ja3.hash` / `ja3s.hash` sticky buffers.
@Suite("JA3 rule matching")
struct Ja3RuleTests {
    private func tlsTransaction(ja3: String, ja3s: String? = nil) -> InspectableTransaction {
        var buffers: [BufferKind: [UInt8]] = [.ja3Hash: Array(ja3.utf8)]
        if let ja3s {
            buffers[.ja3sHash] = Array(ja3s.utf8)
        }
        return InspectableTransaction(
            proto: .tls,
            transport: "tcp",
            clientAddress: "10.0.0.2", clientPort: 51000,
            serverAddress: "93.184.216.34", serverPort: 443,
            buffers: buffers
        )
    }

    @Test("ja3.hash parses as a sticky buffer")
    func parsing() throws {
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (msg:"known bad client"; ja3.hash; content:"cafe0123"; sid:1;)"#
        )
        #expect(rule.contentMatches.first?.buffer == .ja3Hash)
    }

    @Test("A ja3.hash rule fires only on the matching fingerprint")
    func matching() throws {
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (msg:"bad ja3"; ja3.hash; content:"cafe0123deadbeef"; sid:2;)"#
        )
        let engine = DetectionEngine(rules: [rule])
        #expect(engine.stats.transactionRules == 1)

        let hit = engine.inspect(
            tlsTransaction(ja3: "cafe0123deadbeef00112233"), at: Date()
        )
        #expect(hit.map(\.sid) == [2])

        let miss = engine.inspect(
            tlsTransaction(ja3: "00112233445566778899aabb"), at: Date()
        )
        #expect(miss.isEmpty)
    }

    @Test("A TLS event's JA3 fields become rule buffers")
    func eventMapping() throws {
        let event = TransactionEvent(
            type: "tls", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 51000),
            server: Endpoint(address: "93.184.216.34", port: 443),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "example.com", response: "TLS 1.3, TLS_AES_128_GCM_SHA256",
            bytesOut: 0, bytesIn: 0,
            inspectionFields: [
                .tlsSni: Array("example.com".utf8),
                .tlsJa3: Array("cafe0123".utf8),
                .tlsJa3s: Array("beef4567".utf8),
                .tlsJa4: Array("client4".utf8),
                .tlsJa4s: Array("server4".utf8),
                // Log-only fields must not leak into rule buffers.
                .tlsVersion: Array("TLS 1.3".utf8),
            ]
        )
        let tx = try #require(InspectableTransaction(event: event))
        #expect(tx.buffers[.ja3Hash] == Array("cafe0123".utf8))
        #expect(tx.buffers[.ja3sHash] == Array("beef4567".utf8))
        #expect(tx.buffers[.tlsSni] == Array("example.com".utf8))
        #expect(tx.buffers.count == 5)
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (ja4.hash; content:"client4"; ja4s.hash; content:"server4"; sid:44;)"#
        )
        let hits = DetectionEngine(rules: [rule]).inspect(tx, at: Date())
        #expect(hits.map(\.sid) == [44])
        let alert = try #require(hits.first)
        let json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(EveAlert(from: alert))) as? [String: Any]
        #expect(json?["proto"] as? String == "TCP")
        #expect(json?["app_proto"] as? String == "tls")
        #expect(json?["community_id"] != nil)
    }
}
