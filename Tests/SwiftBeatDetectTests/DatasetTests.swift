import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

/// Phase 28: dataset membership and datarep reputation.
@Suite("Datasets")
struct DatasetTests {
    /// Writes a dataset file (base64 entries, one per line) and returns
    /// its path; caller cleans it up.
    private func writeSet(_ entries: [String]) throws -> String {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftbeat-set-\(UUID().uuidString).lst")
        let text = entries.map { Data($0.utf8).base64EncodedString() }.joined(separator: "\n")
        try text.write(to: url, atomically: true, encoding: .utf8)
        return url.path
    }

    private func writeRep(_ entries: [(String, Int)]) throws -> String {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftbeat-rep-\(UUID().uuidString).lst")
        let text = entries.map { "\(Data($0.0.utf8).base64EncodedString()),\($0.1)" }.joined(separator: "\n")
        try text.write(to: url, atomically: true, encoding: .utf8)
        return url.path
    }

    private func dnsTx(query: String) -> InspectableTransaction {
        InspectableTransaction(
            proto: .dns, transport: "udp",
            clientAddress: "10.0.0.2", clientPort: 54321,
            serverAddress: "8.8.8.8", serverPort: 53,
            buffers: [.dnsQuery: Array(query.utf8)]
        )
    }

    @Test("dataset:isset fires when the buffer value is in the set")
    func datasetIsset() throws {
        let path = try writeSet(["evil.example", "bad.example"])
        defer { try? FileManager.default.removeItem(atPath: path) }

        let e = DetectionEngine(rules: RuleSet.parse(text: """
            alert dns any any -> any any (msg:"known-bad domain"; dns.query; \
            dataset:isset,baddomains,type string,load \(path); sid:1;)
            """).rules)
        #expect(e.stats.transactionRules == 1)

        #expect(e.inspect(dnsTx(query: "evil.example"), at: Date()).map(\.sid) == [1])
        #expect(e.inspect(dnsTx(query: "good.example"), at: Date()).isEmpty)
    }

    @Test("dataset:isnotset fires when the value is absent")
    func datasetIsnotset() throws {
        let path = try writeSet(["allowed.example"])
        defer { try? FileManager.default.removeItem(atPath: path) }

        let e = DetectionEngine(rules: RuleSet.parse(text: """
            alert dns any any -> any any (msg:"not allow-listed"; dns.query; \
            dataset:isnotset,allowlist,type string,load \(path); sid:1;)
            """).rules)
        #expect(e.inspect(dnsTx(query: "random.example"), at: Date()).map(\.sid) == [1])
        #expect(e.inspect(dnsTx(query: "allowed.example"), at: Date()).isEmpty)
    }

    @Test("datarep compares the entry's reputation")
    func datarep() throws {
        let path = try writeRep([("sketchy.example", 80), ("mild.example", 20)])
        defer { try? FileManager.default.removeItem(atPath: path) }

        let e = DetectionEngine(rules: RuleSet.parse(text: """
            alert dns any any -> any any (msg:"high-risk domain"; dns.query; \
            datarep:domainrep,>,50,type string,load \(path); sid:1;)
            """).rules)
        #expect(e.inspect(dnsTx(query: "sketchy.example"), at: Date()).map(\.sid) == [1])  // 80 > 50
        #expect(e.inspect(dnsTx(query: "mild.example"), at: Date()).isEmpty)               // 20 !> 50
        #expect(e.inspect(dnsTx(query: "unknown.example"), at: Date()).isEmpty)            // absent
    }

    @Test("An unsupported dataset command (set) defers the rule")
    func statefulSetDefers() throws {
        let e = DetectionEngine(rules: RuleSet.parse(text: """
            alert dns any any -> any any (msg:"collect"; dns.query; \
            dataset:set,seen,type string,load /tmp/seen.lst; sid:1;)
            """).rules)
        #expect(e.stats.deferredForKeyword == 1)
    }

    @Test("Store membership round-trips through base64 files")
    func storeLoading() throws {
        let path = try writeSet(["one", "two", "three"])
        defer { try? FileManager.default.removeItem(atPath: path) }
        var store = DatasetStore()
        let loaded = store.loadSet(name: "s", path: path)
        #expect(loaded)
        #expect(store.contains("s", Array("two".utf8)))
        #expect(!store.contains("s", Array("four".utf8)))
    }

    @Test("A missing dataset file yields an empty set, not a crash")
    func missingFile() {
        var store = DatasetStore()
        let loaded = store.loadSet(name: "s", path: "/nonexistent/path.lst")
        #expect(!loaded)
        #expect(!store.contains("s", Array("anything".utf8)))
    }
}
