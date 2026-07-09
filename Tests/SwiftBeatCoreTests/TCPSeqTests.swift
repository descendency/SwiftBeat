import Testing
@testable import SwiftBeatCore

@Suite("TCP sequence arithmetic")
struct TCPSeqTests {
    @Test("Ordinary ordering")
    func ordinary() {
        #expect(TCPSeq.lt(100, 200))
        #expect(!TCPSeq.lt(200, 100))
        #expect(TCPSeq.gt(200, 100))
        #expect(TCPSeq.le(100, 100))
        #expect(TCPSeq.ge(100, 100))
        #expect(TCPSeq.distance(from: 100, to: 250) == 150)
    }

    @Test("Comparisons hold across the 2³² wraparound")
    func wraparound() {
        let before: UInt32 = 0xFFFF_FFF0
        let after: UInt32 = 0x0000_0010  // 32 past `before`, wrapped
        #expect(TCPSeq.lt(before, after))
        #expect(TCPSeq.gt(after, before))
        #expect(TCPSeq.distance(from: before, to: after) == 32)
    }

    @Test("Equal values are not strictly less or greater")
    func equality() {
        let x: UInt32 = 0xABCD_1234
        #expect(!TCPSeq.lt(x, x))
        #expect(!TCPSeq.gt(x, x))
        #expect(TCPSeq.le(x, x))
        #expect(TCPSeq.ge(x, x))
    }
}
