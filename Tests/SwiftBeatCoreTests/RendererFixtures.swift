import Foundation
import SwiftPacket

/// Deterministic RNG (SplitMix64) so fuzz corpora are reproducible.
struct SeededRNG: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state = state &+ 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
extension PcapFixture {
    static func captured(
        _ frame: [UInt8],
        at timestamp: Date = Date(timeIntervalSince1970: 1_700_000_000)
    ) -> CapturedPacket {
        CapturedPacket(
            data: Data(frame),
            info: CaptureInfo(
                timestamp: timestamp,
                captureLength: frame.count, originalLength: frame.count),
            linkType: .ethernet)
    }
}
func replay(_ frames: [[UInt8]]) -> AsyncStream<CapturedPacket> {
    let packets = frames.enumerated().map { index, frame in
        PcapFixture.captured(
            frame, at: Date(timeIntervalSince1970: 1_700_000_000 + Double(index)))
    }
    return AsyncStream { continuation in
        for packet in packets {
            continuation.yield(packet)
        }
        continuation.finish()
    }
}
