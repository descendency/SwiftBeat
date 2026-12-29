import SwiftBeatCapture
import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("Sniffer engine")
struct SnifferTests {
    /// Runs the engine over a fixture and returns (report, lines),
    /// cleaning up the temp file afterwards.
    private func capture(
        frames: [[UInt8]],
        filter: String? = nil,
        maxPackets: Int? = nil
    ) async throws -> (report: CaptureReport, lines: [String]) {
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: filter)
        var lines: [String] = []
        let sniffer = Sniffer(configuration: .init(maxPackets: maxPackets))
        let report = try await sniffer.run(reader.packets()) {
            lines.append($0)
        }
        return (report, lines)
    }

    @Test("Counts every packet and byte in the fixture")
    func countsAllPackets() async throws {
        let (report, lines) = try await capture(frames: [
            PcapFixture.dnsQueryFrame(),   // 71 bytes
            PcapFixture.tcpSynFrame(),     // 54 bytes
        ])
        #expect(report.packetCount == 2)
        #expect(report.byteCount == 71 + 54)
        #expect(lines.count == 2)
        #expect(lines[0].hasPrefix("#1"))
        #expect(lines[1].hasPrefix("#2"))
    }

    @Test("Stops at the configured packet limit")
    func respectsPacketLimit() async throws {
        let (report, lines) = try await capture(
            frames: [
                PcapFixture.dnsQueryFrame(),
                PcapFixture.tcpSynFrame(),
                PcapFixture.dnsQueryFrame(),
            ],
            maxPackets: 2
        )
        #expect(report.packetCount == 2)
        #expect(lines.count == 2)
    }

    @Test("Kernel-side BPF filter narrows the capture")
    func kernelFilterSelectsUDP() async throws {
        let (report, _) = try await capture(
            frames: [
                PcapFixture.dnsQueryFrame(),
                PcapFixture.tcpSynFrame(),
            ],
            filter: "udp"
        )
        #expect(report.packetCount == 1)
        #expect(report.byteCount == 71)
    }

    // Canary: depends on SwiftPacket's summary format
    // ("Ethernet | IPv4 | UDP | DNS"). If this fails while the counting
    // tests pass, the summary separator changed — update
    // PacketLineFormatter's topLayer extraction, don't delete the test.
    @Test("Breaks packets down by their highest decoded layer")
    func topLayerBreakdown() async throws {
        let (report, _) = try await capture(frames: [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.tcpSynFrame(),
        ])
        #expect(report.topLayerCounts["DNS"] == 1)
        #expect(report.topLayerCounts["TCP"] == 1)
    }
}
