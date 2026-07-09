import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

@Suite("Fast-pattern prefilter")
struct PrefilterTests {
    private func rule(_ text: String) -> Rule {
        RuleSet.parse(text: text).rules[0]
    }

    // MARK: Fast-pattern selection

    @Test("The longest positive content is the default fast pattern")
    func longestWins() {
        let r = rule(#"alert tcp any any -> any any (content:"ab"; content:"abcdef"; sid:1;)"#)
        let fast = PrefilterIndex.fastPattern(of: r)
        #expect(fast?.bytes == Array("abcdef".utf8))
        #expect(fast?.buffer == .payload)
    }

    @Test("An explicit fast_pattern overrides the longest")
    func flaggedWins() {
        let r = rule(#"alert tcp any any -> any any (content:"ab"; fast_pattern; content:"abcdef"; sid:1;)"#)
        #expect(PrefilterIndex.fastPattern(of: r)?.bytes == Array("ab".utf8))
    }

    @Test("The fast pattern is taken from its own buffer")
    func appLayerBuffer() {
        let r = rule(#"alert http any any -> any any (http.uri; content:"/admin"; sid:1;)"#)
        let fast = PrefilterIndex.fastPattern(of: r)
        #expect(fast?.buffer == .httpUri)
        #expect(fast?.bytes == Array("/admin".utf8))
    }

    @Test("A header-only rule has no fast pattern")
    func headerOnly() {
        let r = rule(#"alert tcp any any -> any 22 (msg:"ssh"; sid:1;)"#)
        #expect(PrefilterIndex.fastPattern(of: r) == nil)
    }

    @Test("A rule with only negated content has no fast pattern")
    func negatedOnly() {
        let r = rule(#"alert tcp any any -> any any (content:!"GET"; sid:1;)"#)
        #expect(PrefilterIndex.fastPattern(of: r) == nil)
    }

    // MARK: Candidate narrowing

    @Test("Only rules whose fast pattern is present, plus unconditional, are candidates")
    func candidates() {
        let rules = RuleSet.parse(text: """
            alert tcp any any -> any any (content:"UNION SELECT"; nocase; sid:1;)
            alert tcp any any -> any any (content:"EICAR-STANDARD"; sid:2;)
            alert tcp any any -> any 22 (msg:"ssh"; sid:3;)
            """).rules
        let index = PrefilterIndex(rules: rules)
        #expect(index.fastPatternCount == 2)  // rules 1 and 2; rule 3 is header-only

        let payload = Array("... FROM users UNION SELECT password ...".utf8)
        let candidates = index.candidateIndices(buffer: { $0 == .payload ? payload : nil })
        #expect(candidates.contains(0))   // UNION SELECT present
        #expect(!candidates.contains(1))  // EICAR absent
        #expect(candidates.contains(2))   // header-only, always a candidate
    }

    @Test("Case-insensitive prefilter still selects the rule (full check enforces case)")
    func caseInsensitivePrefilter() {
        let rules = RuleSet.parse(text: """
            alert tcp any any -> any any (content:"union select"; nocase; sid:1;)
            """).rules
        let index = PrefilterIndex(rules: rules)
        let payload = Array("x UNION SELECT y".utf8)
        #expect(index.candidateIndices(buffer: { $0 == .payload ? payload : nil }).contains(0))
    }
}
