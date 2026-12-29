import SwiftBeatCapture
import Foundation
import Testing

@testable import SwiftBeatCore

/// Phase 23: IP defragmentation in front of the analysis loop.
@Suite("IP defragmentation")
struct DefragTests {
    @Test("A fragmented DNS query still pairs with its response")
    func fragmentedQueryPairs() async throws {
        // The 71-byte query splits into three fragments; no downstream
        // consumer could parse any of them alone.
        var frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        #expect(frames.count == 3)
        frames.append(PcapFixture.dnsResponseFrame())

        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        final class Box: @unchecked Sendable { var events: [TransactionEvent] = [] }
        let box = Box()
        let summary = try await DNSTransactionCollector().run(
            defragmented(reader.packets())
        ) { box.events.append($0) }
        let events = box.events

        // Downstream saw two packets: the reassembled query, the response.
        #expect(summary.totalPackets == 2)
        #expect(summary.completed == 1)
        let event = try #require(events.first)
        #expect(event.status == .ok)
        #expect(event.query?.contains("example.com") == true)
    }

    @Test("Unfragmented traffic passes through byte-identical")
    func passThrough() async throws {
        let frames = [PcapFixture.dnsQueryFrame(), PcapFixture.tcpSynFrame()]
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        var seen: [Data] = []
        for try await packet in defragmented(reader.packets()) {
            seen.append(packet.data)
        }
        #expect(seen == frames.map { Data($0) })
    }

    @Test("An incomplete datagram is held back, not delivered broken")
    func incompleteHeldBack() async throws {
        // Drop the last fragment: nothing should reach the consumer.
        let fragments = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        let url = try PcapFixture.write(frames: Array(fragments.dropLast()))
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        var count = 0
        for try await _ in defragmented(reader.packets()) { count += 1 }
        #expect(count == 0)
    }
}
