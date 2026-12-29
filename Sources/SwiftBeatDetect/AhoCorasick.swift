import Foundation

/// A build-once Aho–Corasick automaton that matches many byte patterns
/// against a buffer in a single pass, reporting which pattern IDs occur.
///
/// It backs the fast-pattern prefilter: the engine builds one of these
/// over rules' fast patterns and, for a given buffer, learns which rules
/// could possibly match — so only those get fully evaluated.
///
/// Matching is ASCII case-insensitive: patterns and input are folded to
/// lowercase. That is deliberate. As a prefilter it may only ever
/// *over*-select; the full content check re-verifies case, depth,
/// offset, and ordering, so a case-insensitive prefilter never drops a
/// rule that would have matched.
struct MultiPatternMatcher: Sendable {
    private let children: [[UInt8: Int]]
    private let fail: [Int]
    private let outputs: [[Int]]
    /// True when no pattern was added; such an automaton matches nothing.
    let isEmpty: Bool

    init(patterns: [(bytes: [UInt8], id: Int)]) {
        var children: [[UInt8: Int]] = [[:]]  // node 0 is the root
        var outputs: [[Int]] = [[]]
        var added = false

        // Trie construction over case-folded bytes.
        for (bytes, id) in patterns {
            guard !bytes.isEmpty else { continue }
            added = true
            var node = 0
            for raw in bytes {
                let b = Self.fold(raw)
                if let next = children[node][b] {
                    node = next
                } else {
                    children.append([:])
                    outputs.append([])
                    let next = children.count - 1
                    children[node][b] = next
                    node = next
                }
            }
            outputs[node].append(id)
        }

        // Failure links, computed breadth-first over the finished trie.
        var fail = [Int](repeating: 0, count: children.count)
        var queue: [Int] = []
        for (_, node) in children[0] { queue.append(node) }  // depth-1 fail = root
        var head = 0
        while head < queue.count {
            let u = queue[head]
            head += 1
            for (b, v) in children[u] {
                queue.append(v)
                var f = fail[u]
                while f != 0 && children[f][b] == nil { f = fail[f] }
                let target = children[f][b] ?? 0
                fail[v] = (target == v) ? 0 : target
                if !outputs[fail[v]].isEmpty {
                    var seen = Set(outputs[v])
                    for id in outputs[fail[v]] where seen.insert(id).inserted {
                        outputs[v].append(id)
                    }
                }
            }
        }

        self.children = children
        self.fail = fail
        self.outputs = outputs
        self.isEmpty = !added
    }

    /// Appends every pattern ID occurring in `haystack` into `result`,
    /// avoiding intermediate set allocations on the hot path.
    func matchIDs(in haystack: [UInt8], into result: inout Set<Int>) {
        guard !isEmpty else { return }
        var state = 0
        for raw in haystack {
            let b = Self.fold(raw)
            while state != 0 && children[state][b] == nil { state = fail[state] }
            state = children[state][b] ?? 0
            if !outputs[state].isEmpty { result.formUnion(outputs[state]) }
        }
    }

    /// The set of pattern IDs whose pattern occurs anywhere in `haystack`.
    func matchedIDs(in haystack: [UInt8]) -> Set<Int> {
        var result = Set<Int>()
        matchIDs(in: haystack, into: &result)
        return result
    }

    private static func fold(_ byte: UInt8) -> UInt8 {
        (byte >= 65 && byte <= 90) ? byte + 32 : byte  // A–Z → a–z
    }
}
