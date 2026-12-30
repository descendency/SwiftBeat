import Foundation
import SwiftBeatCapture
import Testing
@testable import SwiftBeatCore

@Suite("DNS over TCP")
struct DNSOverTCPTests {
    /// A query and its answer, each cut in two.
    private func frames() -> [[UInt8]] {
        func message(_ frame: [UInt8]) -> [UInt8] {
            let dns = Array(frame[42...])
            return [UInt8(dns.count >> 8), UInt8(dns.count & 0xFF)] + dns
        }
        func segment(_ fromClient: Bool, _ seq: Int, _ ack: Int, _ flags: PcapFixture.TCPFlags,
                     _ payload: ArraySlice<UInt8> = []) -> [UInt8] {
            PcapFixture.tcpFrame(
                fromClient: fromClient, seq: UInt32(seq), ack: UInt32(ack), flags: flags,
                payload: Array(payload), serverPort: 53)
        }
        let query = message(PcapFixture.dnsQueryFrame())
        let answer = message(PcapFixture.dnsResponseFrame())
        let ack = PcapFixture.TCPFlags(ack: true)
        return [
            segment(true, 1000, 0, .init(syn: true)),
            segment(false, 5000, 1001, .init(syn: true, ack: true)),
            segment(true, 1001, 5001, ack),
            segment(true, 1001, 5001, ack, query[..<9]),
            segment(true, 1010, 5001, ack, query[9...]),
            segment(false, 5001, 1001 + query.count, ack, answer[..<20]),
            segment(false, 5021, 1001 + query.count, ack, answer[20...]),
        ]
    }

    private final class Box: @unchecked Sendable {
        var events: [TransactionEvent] = []
        var bytes = Data()
    }

    private func check(_ box: Box) throws {
        #expect(box.events.count == 1)
        let event = try #require(box.events.first)
        #expect(event.status == .ok)
        #expect(event.query?.contains("example.com") == true)
    }

    @Test("The analysis engine reports the transaction and the streams")
    func analysisEngine() async throws {
        let url = try PcapFixture.write(frames: frames())
        defer { try? FileManager.default.removeItem(at: url) }
        let box = Box()
        var bus = EventBus()
        bus.subscribe { if case .transaction(let event, _) = $0 { box.events.append(event) } }
        let summary = try await AnalysisEngine().run(
            openFileSource(path: url.path, filter: nil).packets(), bus: bus,
            streamHandler: { event, _ in if case .data(_, _, let data) = event { box.bytes += data } })
        #expect(summary.transactions == 1)
        #expect(box.bytes.count == 31 + 47)
        try check(box)
    }

    @Test("The DNS collector reports the transaction")
    func collector() async throws {
        let url = try PcapFixture.write(frames: frames())
        defer { try? FileManager.default.removeItem(at: url) }
        let box = Box()
        _ = try await DNSTransactionCollector().run(
            openFileSource(path: url.path, filter: nil).packets()) { box.events.append($0) }
        try check(box)
    }
}
