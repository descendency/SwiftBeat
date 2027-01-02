import Foundation
import SwiftBeatCore

/// A bucket of rules with a fast-pattern prefilter.
///
/// Each rule contributes at most one *fast pattern* (an explicitly
/// flagged content, else its longest positive content) on one buffer.
/// An Aho–Corasick automaton per buffer answers, for a given set of
/// buffers, which rules' fast patterns are present — those become
/// candidates. Rules with no usable fast pattern (header-only, or only
/// negated content) can't be prefiltered and are always candidates.
///
/// The prefilter only narrows *which* rules are fully evaluated; every
/// candidate is still checked in full, so results are identical to a
/// linear scan.
struct PrefilterIndex: Sendable {
    let rules: [Rule]
    /// Compiled PCREs aligned 1-to-1 with `rules`, avoiding both SID
    /// collisions and per-rule dictionary lookups during evaluation.
    let compiledPCREs: [[CompiledPCRE]]
    private let unconditional: [Int]
    private let matchers: [BufferKind: MultiPatternMatcher]
    /// Finds the fast patterns on the raw payload.
    var payloadMatcher: MultiPatternMatcher? { matchers[.payload] }

    init(rules: [Rule], compiledPCREs: [[CompiledPCRE]] = []) {
        self.rules = rules
        self.compiledPCREs = compiledPCREs.isEmpty
            ? Array(repeating: [], count: rules.count)
            : compiledPCREs
        var unconditional: [Int] = []
        var byBuffer: [BufferKind: [(bytes: [UInt8], id: Int)]] = [:]

        for (index, rule) in rules.enumerated() {
            if let fast = Self.fastPattern(of: rule) {
                byBuffer[fast.buffer, default: []].append((bytes: fast.bytes, id: index))
            } else {
                unconditional.append(index)
            }
        }

        self.unconditional = unconditional
        self.matchers = byBuffer.mapValues { MultiPatternMatcher(patterns: $0) }
    }

    init(_ rules: [(rule: Rule, pcre: [CompiledPCRE])]) {
        self.init(rules: rules.map(\.rule), compiledPCREs: rules.map(\.pcre))
    }

    /// Ascending indices of rules that could match, given a buffer
    /// provider. Always includes the unconditional rules.
    func candidateIndices(buffer provider: (BufferKind) -> [UInt8]?) -> [Int] {
        var matched = Set<Int>()
        for (kind, matcher) in matchers {
            if let bytes = provider(kind) {
                matcher.matchIDs(in: bytes, into: &matched)
            }
        }
        // Fast path: on benign traffic with no fast-pattern hits, return
        // the pre-sorted unconditional array directly with zero allocations.
        if matched.isEmpty { return unconditional }
        matched.formUnion(unconditional)
        return matched.sorted()
    }

    /// Rules in this bucket that carry a usable fast pattern.
    var fastPatternCount: Int { rules.count - unconditional.count }

    func fastPatternCount(where isCounted: (Rule) -> Bool) -> Int {
        rules.count(where: isCounted) - unconditional.count { isCounted(rules[$0]) }
    }

    /// Selects a rule's fast pattern: an explicitly flagged positive
    /// content if present, otherwise the longest positive content. Nil
    /// when the rule has no positive content to prefilter on.
    static func fastPattern(of rule: Rule) -> (buffer: BufferKind, bytes: [UInt8])? {
        let positives = rule.contentMatches.filter { !$0.negated && !$0.pattern.isEmpty }
        guard !positives.isEmpty else { return nil }
        if let flagged = positives.first(where: { $0.fastPattern }) {
            return (flagged.buffer, flagged.pattern)
        }
        let longest = positives.max { $0.pattern.count < $1.pattern.count }!
        return (longest.buffer, longest.pattern)
    }
}
