import SwiftBeatCapture
import Foundation
import SwiftPacket
import Testing
@testable import SwiftBeatCore

/// Phase 29: weird.log anomaly detection.
@Suite("Weird detection")
struct WeirdTests {
    private func captured(_ frame: [UInt8]) -> CapturedPacket {
        CapturedPacket(
            data: Data(frame),
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1_700_000_000),
                captureLength: frame.count, originalLength: frame.count
            ),
            linkType: .ethernet
        )
    }

    @Test("The analysis engine publishes weird events when enabled")
    func enginePublishesWeirds() async throws {
        let url = try PcapFixture.write(frames: [
            PcapFixture.badIPChecksumFrame(),
            PcapFixture.dnsQueryFrame(),
        ])
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try openFileSource(path: url.path, filter: nil)

        final class Sink: @unchecked Sendable { var weirds: [WeirdRecord] = [] }
        let sink = Sink()
        var bus = EventBus()
        bus.subscribe { if case .weird(let w) = $0 { sink.weirds.append(w) } }

        let engine = AnalysisEngine(weirdDetection: true)
        _ = try await engine.run(reader.packets(), bus: bus)
        #expect(sink.weirds.contains { $0.name == "bad_IP_checksum" })
    }

    @Test("Weird detection is off by default (no cost for ids/notice)")
    func offByDefault() async throws {
        let url = try PcapFixture.write(frames: [PcapFixture.badIPChecksumFrame()])
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try openFileSource(path: url.path, filter: nil)

        final class Sink: @unchecked Sendable { var count = 0 }
        let sink = Sink()
        var bus = EventBus()
        bus.subscribe { if case .weird = $0 { sink.count += 1 } }

        let engine = AnalysisEngine()  // default: off
        _ = try await engine.run(reader.packets(), bus: bus)
        #expect(sink.count == 0)
    }

    @Test("A weird record round-trips through its TSV columns")
    func logLine() {
        let weird = WeirdRecord(
            ts: 1000, name: "content_gap", addl: "512 bytes missing",
            originatorAddress: "10.0.0.2", originatorPort: 50000,
            responderAddress: "1.2.3.4", responderPort: 80
        )
        let columns = weird.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = WeirdRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
        #expect(columns.contains("content_gap"))
    }
}
