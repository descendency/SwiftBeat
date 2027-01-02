import Foundation

/// Evaluates `content` matches against buffers. Pure and
/// source-agnostic: the caller supplies the bytes for each `BufferKind`,
/// so the same logic serves both packet payloads and app-layer buffers.
enum ContentEvaluator {
    /// True when every content matches. Contents are grouped by buffer
    /// (contiguously, the way Suricata emits them under a sticky
    /// buffer); each group is checked against that buffer, with relative
    /// modifiers (`distance`/`within`) chaining within the group.
    static func matches(
        _ contents: [ContentMatch],
        buffer provider: (BufferKind) -> [UInt8]?
    ) -> Bool {
        guard !contents.isEmpty else { return true }

        var groups: [(BufferKind, [ContentMatch])] = []
        for content in contents {
            if let last = groups.last, last.0 == content.buffer {
                groups[groups.count - 1].1.append(content)
            } else {
                groups.append((content.buffer, [content]))
            }
        }

        for (kind, group) in groups {
            guard let bytes = provider(kind) else {
                // Buffer absent: a required (non-negated) content can't
                // match; a purely negated group is vacuously satisfied.
                if group.contains(where: { !$0.negated }) { return false }
                continue
            }
            if !matchesBuffer(group, bytes) { return false }
        }
        return true
    }

    /// Evaluates one buffer's contents in order, threading the end of
    /// each match to the next content's relative window and backtracking
    /// when an earlier match prevents a subsequent relative content from
    /// succeeding.
    static func matchesBuffer(_ contents: [ContentMatch], _ buffer: [UInt8]) -> Bool {
        var budget = 1024
        return matchFrom(contents, index: 0, previousEnd: 0, in: buffer, budget: &budget)
    }

    private static func matchFrom(
        _ contents: [ContentMatch],
        index: Int,
        previousEnd: Int,
        in buffer: [UInt8],
        budget: inout Int
    ) -> Bool {
        guard index < contents.count else { return true }
        let content = contents[index]
        var lower: Int
        let upper: Int
        if content.startsWith {
            (lower, upper) = (0, content.pattern.count)
        } else if content.distance != nil || content.within != nil {
            lower = previousEnd + (content.distance ?? 0)
            upper = content.within.map { lower + $0 } ?? buffer.count
        } else {
            lower = content.offset ?? 0
            upper = content.depth.map { lower + $0 } ?? buffer.count
        }

        // Only one place is left for what has to be at the end.
        if content.endsWith { lower = max(lower, buffer.count - content.pattern.count) }

        if content.negated {
            let found = firstIndex(
                of: content.pattern, in: buffer,
                from: lower, upTo: upper, nocase: content.nocase
            )
            guard found == nil else { return false }
            return matchFrom(
                contents, index: index + 1, previousEnd: previousEnd,
                in: buffer, budget: &budget
            )
        }

        let hasLaterRelative = contents[(index + 1)...].contains {
            $0.distance != nil || $0.within != nil
        }

        var searchStart = lower
        while true {
            guard let found = firstIndex(
                of: content.pattern, in: buffer,
                from: searchStart, upTo: upper, nocase: content.nocase
            ) else {
                return false
            }
            let nextEnd = found + content.pattern.count
            if matchFrom(
                contents, index: index + 1, previousEnd: nextEnd,
                in: buffer, budget: &budget
            ) {
                return true
            }
            // Only retry later occurrences if a downstream content is
            // anchored relative to this match.
            guard hasLaterRelative, budget > 0 else { return false }
            budget -= 1
            searchStart = found + 1
            if searchStart > upper { return false }
        }
    }

    /// Naive substring search within `bytes[from..<upTo]`, optionally
    /// ASCII case-insensitive. Phase 10 replaces this with a
    /// multi-pattern automaton for scale.
    static func firstIndex(
        of pattern: [UInt8], in bytes: [UInt8],
        from: Int, upTo: Int, nocase: Bool
    ) -> Int? {
        let start = max(0, from)
        let end = min(upTo, bytes.count)
        if pattern.isEmpty { return start <= end ? start : nil }
        let count = pattern.count
        if end - start < count { return nil }

        var i = start
        while i <= end - count {
            var matched = true
            for j in 0..<count where !equal(bytes[i + j], pattern[j], nocase: nocase) {
                matched = false
                break
            }
            if matched { return i }
            i += 1
        }
        return nil
    }

    private static func equal(_ a: UInt8, _ b: UInt8, nocase: Bool) -> Bool {
        if a == b { return true }
        guard nocase else { return false }
        return fold(a) == fold(b)
    }

    private static func fold(_ byte: UInt8) -> UInt8 {
        (byte >= 65 && byte <= 90) ? byte + 32 : byte  // A–Z → a–z
    }
}
