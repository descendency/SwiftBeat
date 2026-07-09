import Testing
@testable import SwiftBeatDetect

@Suite("Content evaluation")
struct ContentMatchingTests {
    private func content(
        _ pattern: String,
        buffer: BufferKind = .payload,
        negated: Bool = false,
        nocase: Bool = false,
        depth: Int? = nil,
        offset: Int? = nil,
        distance: Int? = nil,
        within: Int? = nil
    ) -> ContentMatch {
        ContentMatch(
            buffer: buffer, pattern: Array(pattern.utf8), negated: negated,
            nocase: nocase, depth: depth, offset: offset,
            distance: distance, within: within
        )
    }

    private func matches(_ contents: [ContentMatch], _ text: String) -> Bool {
        let bytes = Array(text.utf8)
        return ContentEvaluator.matches(contents) { $0 == .payload ? bytes : nil }
    }

    @Test("Plain substring presence")
    func substring() {
        #expect(matches([content("cat")], "concatenate"))
        #expect(!matches([content("dog")], "concatenate"))
    }

    @Test("nocase folds ASCII case")
    func nocase() {
        #expect(matches([content("CAT", nocase: true)], "concatenate"))
        #expect(!matches([content("CAT")], "concatenate"))
    }

    @Test("offset skips leading bytes; depth limits the window")
    func offsetAndDepth() {
        // "abc" appears at index 0 and 6.
        #expect(matches([content("abc", offset: 3)], "abcXYZabc"))     // found at 6
        #expect(!matches([content("abc", depth: 6, offset: 3)], "abcXYZabc")) // window [3,6) excludes both
        #expect(matches([content("abc", depth: 3)], "abcXYZ"))         // within first 3 bytes
        #expect(!matches([content("XYZ", depth: 3)], "abcXYZ"))        // outside first 3
    }

    @Test("Negated content must be absent")
    func negated() {
        #expect(matches([content("evil", negated: true)], "all good here"))
        #expect(!matches([content("evil", negated: true)], "some evil here"))
    }

    @Test("distance requires a gap after the previous match")
    func distance() {
        // "A" then "B" at least 3 bytes after A's end.
        #expect(matches([content("A"), content("B", distance: 3)], "A___B"))   // gap 3
        #expect(!matches([content("A"), content("B", distance: 3)], "A_B"))    // gap only 1
    }

    @Test("within bounds how far after the previous match to look")
    func within() {
        #expect(matches([content("A"), content("B", within: 2)], "A_B"))       // B within 2
        #expect(!matches([content("A"), content("B", within: 2)], "A____B"))   // B too far
    }

    @Test("Multiple contents on one buffer must all match")
    func multiContent() {
        #expect(matches([content("GET"), content("HTTP")], "GET /x HTTP/1.1"))
        #expect(!matches([content("GET"), content("HTTP")], "GET /x only"))
    }

    @Test("Contents across buffers each need their own buffer present")
    func crossBuffer() {
        let uri = Array("/admin".utf8)
        let host = Array("evil.example".utf8)
        let contents = [
            content("/admin", buffer: .httpUri),
            content("evil", buffer: .httpHost),
        ]
        let present = ContentEvaluator.matches(contents) { kind in
            switch kind {
            case .httpUri: uri
            case .httpHost: host
            default: nil
            }
        }
        #expect(present)

        // Missing host buffer → the required host content can't match.
        let missingHost = ContentEvaluator.matches(contents) { kind in
            kind == .httpUri ? uri : nil
        }
        #expect(!missingHost)
    }

    @Test("An empty content list matches (header-only rules)")
    func emptyMatches() {
        #expect(matches([], "anything"))
    }
}
