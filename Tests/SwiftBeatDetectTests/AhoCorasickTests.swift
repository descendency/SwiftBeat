import Foundation
import Testing
@testable import SwiftBeatDetect

@Suite("Aho–Corasick multi-pattern matcher")
struct AhoCorasickTests {
    private func bytes(_ s: String) -> [UInt8] { Array(s.utf8) }

    private func matcher(_ patterns: [(String, Int)]) -> MultiPatternMatcher {
        MultiPatternMatcher(patterns: patterns.map { (bytes: bytes($0.0), id: $0.1) })
    }

    @Test("A single pattern is found by id")
    func single() {
        let m = matcher([("attack", 7)])
        #expect(m.matchedIDs(in: bytes("under attack now")) == [7])
        #expect(m.matchedIDs(in: bytes("nothing here")).isEmpty)
    }

    @Test("Overlapping patterns are all reported (classic he/she/his/hers)")
    func overlapping() {
        let m = matcher([("he", 1), ("she", 2), ("his", 3), ("hers", 4)])
        // "ushers" contains she(2), he(1), hers(4).
        #expect(m.matchedIDs(in: bytes("ushers")) == [1, 2, 4])
        #expect(m.matchedIDs(in: bytes("his")) == [3])
    }

    @Test("Matching is case-insensitive (superset prefilter)")
    func caseInsensitive() {
        let m = matcher([("ADMIN", 1)])
        #expect(m.matchedIDs(in: bytes("GET /admin/login")) == [1])
        #expect(m.matchedIDs(in: bytes("GET /AdMiN")) == [1])
    }

    @Test("Two rules sharing a pattern both fire")
    func sharedPattern() {
        let m = matcher([("evil", 1), ("evil", 2)])
        #expect(m.matchedIDs(in: bytes("evil.example")) == [1, 2])
    }

    @Test("An empty automaton matches nothing")
    func emptyAutomaton() {
        let m = MultiPatternMatcher(patterns: [])
        #expect(m.isEmpty)
        #expect(m.matchedIDs(in: bytes("anything")).isEmpty)
    }

    @Test("Empty patterns are ignored")
    func emptyPatterns() {
        let m = MultiPatternMatcher(patterns: [([], 1), (bytes("x"), 2)])
        #expect(m.matchedIDs(in: bytes("xyz")) == [2])
    }

    @Test("A pattern at the very start and end of the buffer is found")
    func boundaries() {
        let m = matcher([("ab", 1), ("yz", 2)])
        #expect(m.matchedIDs(in: bytes("abcxyz")) == [1, 2])
    }

    /// Every table size and every way to cut the input gives the same answer as
    /// a plain search.
    @Test("Matches agree with a plain search", arguments: [1, 40, 200, 1 << 22])
    func plainSearch(tableLimit: Int) {
        var generator = SystemRandomNumberGenerator()
        let alphabet = Array("abAB\u{0}\u{7f}".utf8) + [0xFF, 0x80]
        func bytes(_ count: Int) -> [UInt8] {
            (0..<count).map { _ in alphabet.randomElement(using: &generator)! }
        }
        func folded(_ bytes: [UInt8]) -> [UInt8] {
            bytes.map { $0 >= 65 && $0 <= 90 ? $0 + 32 : $0 }
        }
        for _ in 0..<60 {
            let patterns = (0..<25).map { (bytes: bytes(Int.random(in: 1...7)), id: $0) }
            let matcher = MultiPatternMatcher(patterns: patterns, tableLimit: tableLimit)
            let text = bytes(80)
            var expected = Set<[Int]>()
            for (pattern, id) in patterns {
                for end in pattern.count...text.count
                where folded(Array(text[(end - pattern.count)..<end])) == folded(pattern) {
                    expected.insert([id, end])
                }
            }
            let cut = Int.random(in: 0...80)
            var found = Set<[Int]>()
            var state = MultiPatternMatcher.start
            matcher.scan(Array(text[..<cut]), from: &state) { ids, end in
                for id in ids { found.insert([id, end]) }
            }
            matcher.scan(Array(text[cut...]), from: &state) { ids, end in
                for id in ids { found.insert([id, cut + end]) }
            }
            #expect(found == expected)
            #expect(matcher.matchedIDs(in: text) == Set(expected.map { $0[0] }))
        }
    }
}
