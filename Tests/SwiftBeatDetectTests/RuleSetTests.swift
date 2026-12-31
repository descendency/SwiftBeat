import Foundation
import Testing
@testable import SwiftBeatDetect

@Suite("Rule set loading")
struct RuleSetTests {
    // A small corpus resembling a real .rules file: comments, blank
    // lines, a line continuation, valid rules, and one broken rule.
    private let corpus = #"""
    # Example ruleset
    alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"HTTP to external"; flow:to_server; sid:1; rev:1;)

    alert http any any -> any any (msg:"admin path"; \
        http.uri; content:"/admin"; nocase; sid:2; rev:1;)
    alert dns any any -> any 53 (msg:"suspicious lookup"; dns.query; content:"evil.example"; sid:3;)
    # a disabled rule below
    # alert tcp any any -> any any (msg:"disabled"; sid:99;)
    this is not a valid rule
    alert tls any any -> any 443 (msg:"sni"; tls.sni; content:"bad.example"; sid:4;)
    """#

    @Test("Comments and blanks are skipped; valid rules parse; bad ones are collected")
    func mixedCorpus() {
        let set = RuleSet.parse(text: corpus)
        #expect(set.rules.count == 4)
        #expect(set.errors.count == 1)
        #expect(set.errors.first?.reason.contains("options") == true)
    }

    @Test("A continued line is joined before parsing")
    func lineContinuation() {
        let set = RuleSet.parse(text: corpus)
        let adminRule = set.rules.first { $0.meta.sid == 2 }
        #expect(adminRule != nil)
        #expect(adminRule?.contentMatches.first?.buffer == .httpUri)
        #expect(adminRule?.contentMatches.first?.nocase == true)
    }

    @Test("Source line numbers are tracked for errors")
    func errorLineNumbers() {
        let set = RuleSet.parse(text: corpus)
        // "this is not a valid rule" is on line 9 of the corpus.
        #expect(set.errors.first?.line == 9)
    }

    @Test("Coverage stats break rules down and flag uninterpreted keywords")
    func stats() {
        let text = #"""
        alert tcp any any -> any any (content:"x"; byte_test:4,>,1,0; sid:1;)
        alert http any any -> any any (http.uri; content:"y"; pcre:"/z/"; sid:2;)
        """#
        let set = RuleSet.parse(text: text)
        #expect(set.actionFrequency["alert"] == 2)
        #expect(set.protocolFrequency["tcp"] == 1)
        #expect(set.protocolFrequency["http"] == 1)

        let unsupported = set.unsupportedKeywordFrequency
        #expect(unsupported["byte_test"] == 1)
        // content, http.uri, and pcre (Phase 24) are interpreted.
        #expect(unsupported["pcre"] == nil)
        #expect(unsupported["content"] == nil)
        #expect(unsupported["http.uri"] == nil)
    }
}

@Suite("Shipped rules")
struct ShippedRuleTests {
    @Test("Every rule in this repository is used", arguments: ["sample.rules", "detect.rules"])
    func shippedRules(_ name: String) throws {
        let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("rules")
        let set = try RuleSet.load(paths: [folder.appendingPathComponent(name).path])
        #expect(set.errors.isEmpty)
        let stats = DetectionEngine(rules: set.rules, variables: .standard).stats
        #expect(stats.deferredForKeyword == 0)
        #expect(stats.skippedProtocol == 0)
        #expect(stats.packetRules + stats.transactionRules == set.rules.count)
    }
}
