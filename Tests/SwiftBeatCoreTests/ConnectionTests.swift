import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("Connection UID")
struct ConnectionUIDTests {
    @Test("A UID is 'C' plus 17 base62 characters")
    func format() {
        var rng = SeededRNG(seed: 1)
        let uid = ConnectionUID.generate(using: &rng)
        #expect(uid.hasPrefix("C"))
        #expect(uid.count == 18)
        let base62 = Set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        #expect(uid.dropFirst().allSatisfy { base62.contains($0) })
    }

    @Test("Successive UIDs differ")
    func distinct() {
        var rng = SeededRNG(seed: 42)
        let a = ConnectionUID.generate(using: &rng)
        let b = ConnectionUID.generate(using: &rng)
        #expect(a != b)
    }
}

@Suite("Connection record encoding")
struct ConnectionRecordTests {
    private func sample() -> ConnectionRecord {
        ConnectionRecord(
            ts: 1_700_000_000.5, uid: "CabcABC0123456789",
            originatorAddress: "192.168.1.10", originatorPort: 50000,
            responderAddress: "203.0.113.5", responderPort: 80,
            proto: "tcp", service: "http", duration: 0.6,
            originatorBytes: 100, responderBytes: 200,
            connectionState: "SF", history: "ShADdFf",
            originatorPackets: 4, originatorIPBytes: 460,
            responderPackets: 3, responderIPBytes: 380
        )
    }

    @Test("The TSV line and header have matching column counts")
    func tsv() {
        let columns = sample().logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = ConnectionRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
        #expect(columns.count == 18)   // + community_id (Phase 32)
        #expect(String(columns[1]) == "CabcABC0123456789")   // uid
        #expect(String(columns[11]) == "SF")                  // conn_state
    }

    @Test("JSON uses Zeek field names")
    func jsonKeys() throws {
        let data = try JSONEncoder().encode(sample())
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(object["uid"] as? String == "CabcABC0123456789")
        #expect(object["id.orig_h"] as? String == "192.168.1.10")
        #expect(object["id.resp_p"] as? Int == 80)
        #expect(object["conn_state"] as? String == "SF")
        #expect(object["orig_pkts"] as? Int == 4)
        #expect(object["history"] as? String == "ShADdFf")
    }
}
