import SwiftBeatCapture
import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("Flow collector")
struct FlowCollectorTests {
    private func collect(
        frames: [[UInt8]]
    ) async throws -> (summary: FlowSummary, records: [FlowRecord]) {
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        // Huge interval/timeout (in capture time): all records should
        // come from the end-of-capture flush.
        let collector = FlowCollector(
            reportInterval: .seconds(100_000),
            timeout: .seconds(100_000)
        )
        final class Box: @unchecked Sendable {
            var records: [FlowRecord] = []
        }
        let box = Box()
        let summary = try await collector.run(reader.packets()) {
            box.records.append($0)
        }
        return (summary, box.records)
    }

    @Test("A DNS exchange and a TCP SYN become two flows")
    func endToEndFlows() async throws {
        let (summary, records) = try await collect(frames: [
            PcapFixture.dnsQueryFrame(),     // 71 B, client → server
            PcapFixture.dnsResponseFrame(),  // 87 B, server → client
            PcapFixture.tcpSynFrame(),       // 54 B
        ])

        #expect(summary.totalPackets == 3)
        #expect(summary.trackedPackets == 3)
        #expect(summary.distinctFlows == 2)
        #expect(records.count == 2)
        #expect(records.allSatisfy { $0.status == .closed })

        let udp = records.first { $0.transport == "udp" }
        #expect(udp != nil)
        if let udp {
            // The query arrived first, so the client is the initiator.
            #expect(udp.source == Endpoint(address: "10.0.0.2", port: 54321))
            #expect(udp.destination == Endpoint(address: "8.8.8.8", port: 53))
            #expect(udp.packetsOut == 1)
            #expect(udp.bytesOut == 71)
            #expect(udp.packetsIn == 1)
            #expect(udp.bytesIn == 87)
        }

        let tcp = records.first { $0.transport == "tcp" }
        #expect(tcp != nil)
        if let tcp {
            #expect(tcp.packetsOut == 1)
            #expect(tcp.bytesOut == 54)
            #expect(tcp.packetsIn == 0)
        }
    }

    @Test("Flow records round-trip through JSON")
    func recordsEncodeAsJSON() async throws {
        let (_, records) = try await collect(frames: [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ])
        let record = try #require(records.first)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(record)
        let decoded = try JSONDecoder().decode(FlowRecord.self, from: data)

        #expect(decoded.source == record.source)
        #expect(decoded.bytesOut == record.bytesOut)
        #expect(decoded.status == record.status)
    }

    @Test("Frames that nothing can read are in the summary")
    func unreadFrames() async throws {
        var unknown = PcapFixture.tcpSynFrame()
        (unknown[12], unknown[13]) = (0x99, 0x99)
        let (summary, records) = try await collect(frames: [PcapFixture.tcpSynFrame(), unknown])
        #expect(records.count == 1)
        #expect(summary.unread.summaryText == "1 frame could not be read: 1 with EtherType 0x9999")
    }
}
