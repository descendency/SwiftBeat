import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("DNS transaction tracker")
struct DNSTransactionTrackerTests {
    private let client = Endpoint(address: "10.0.0.2", port: 54321)
    private let server = Endpoint(address: "8.8.8.8", port: 53)

    private var flowKey: FlowKey {
        FlowKey(transport: "udp", between: client, and: server)
    }

    private func query(
        id: UInt16 = 0xBEEF,
        bytes: Int = 71,
        name: String = "A example.com"
    ) -> DNSSample {
        DNSSample(
            flowKey: flowKey,
            sourceEndpoint: client,
            message: DNSMessageView(
                transactionID: id,
                isResponse: false,
                questionSummary: name,
                queryName: "example.com",
                responseSummary: nil,
                isError: false
            ),
            bytes: bytes
        )
    }

    private func response(
        id: UInt16 = 0xBEEF,
        bytes: Int = 87,
        isError: Bool = false
    ) -> DNSSample {
        DNSSample(
            flowKey: flowKey,
            sourceEndpoint: server,
            message: DNSMessageView(
                transactionID: id,
                isResponse: true,
                questionSummary: "A example.com",
                responseSummary: isError ? "NXDOMAIN, 0 answer(s)" : "NOERROR, 1 answer(s)",
                isError: isError
            ),
            bytes: bytes
        )
    }

    @Test("Query plus response yields one ok event with latency")
    func completedTransaction() {
        var tracker = DNSTransactionTracker()
        #expect(tracker.observe(query(), at: .zero).isEmpty)

        let events = tracker.observe(response(), at: .seconds(1))
        #expect(events.count == 1)
        guard let event = events.first else { return }
        #expect(event.status == .ok)
        #expect(event.client == client)
        #expect(event.server == server)
        #expect(event.startSeconds == 0)
        #expect(event.durationMilliseconds == 1000)
        #expect(event.query == "A example.com")
        #expect(event.response == "NOERROR, 1 answer(s)")
        #expect(event.bytesOut == 71)
        #expect(event.bytesIn == 87)
        #expect(event.inspectionText(.dnsQuery) == "example.com")  // detection buffer survives pairing
        #expect(tracker.pendingCount == 0)
    }

    @Test("An error response yields an error event")
    func errorTransaction() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(), at: .zero)
        let events = tracker.observe(response(isError: true), at: .milliseconds(500))
        #expect(events.first?.status == .error)
        #expect(events.first?.durationMilliseconds == 500)
    }

    @Test("Unanswered queries are swept when later traffic arrives")
    func unansweredSweep() {
        var tracker = DNSTransactionTracker(configuration: .init(timeout: .seconds(10)))
        _ = tracker.observe(query(id: 1), at: .zero)

        let events = tracker.observe(query(id: 2), at: .seconds(11))
        #expect(events.count == 1)
        #expect(events.first?.status == .unanswered)
        #expect(events.first?.startSeconds == 0)
        #expect(tracker.pendingCount == 1)  // query id 2 still waiting
    }

    @Test("A response with no pending query is unmatched")
    func unmatchedResponse() {
        var tracker = DNSTransactionTracker()
        let events = tracker.observe(response(id: 0x9999), at: .seconds(2))
        #expect(events.count == 1)
        guard let event = events.first else { return }
        #expect(event.status == .unmatched)
        #expect(event.client == client)
        #expect(event.server == server)
        #expect(event.bytesIn == 87)
        #expect(event.bytesOut == 0)
    }

    @Test("Retransmitted queries accumulate bytes but keep the first timestamp")
    func retransmission() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(), at: .zero)
        _ = tracker.observe(query(), at: .seconds(1))  // retransmit
        #expect(tracker.pendingCount == 1)

        let events = tracker.observe(response(), at: .seconds(2))
        guard let event = events.first else { return }
        #expect(event.bytesOut == 142)  // both attempts
        #expect(event.startSeconds == 0)
        #expect(event.durationMilliseconds == 2000)
    }

    @Test("Flush reports everything still pending as unanswered")
    func flushReportsPending() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(id: 1), at: .zero)
        _ = tracker.observe(query(id: 2), at: .seconds(1))

        let events = tracker.flush(at: .seconds(2))
        #expect(events.count == 2)
        #expect(events.allSatisfy { $0.status == .unanswered })
        #expect(events[0].startSeconds <= events[1].startSeconds)
        #expect(tracker.pendingCount == 0)
    }
}

@Suite("DNS transaction collector")
struct DNSTransactionCollectorTests {
    private func collect(
        frames: [[UInt8]]
    ) async throws -> (summary: DNSSummary, events: [TransactionEvent]) {
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        var events: [TransactionEvent] = []
        let summary = try await DNSTransactionCollector().run(reader.packets()) {
            events.append($0)
        }
        return (summary, events)
    }

    // Canary for the guessed DNS APIs and the NOERROR heuristic in
    // SwiftPacketBridge.dnsMessageView: a matched, healthy exchange
    // must come out as `.ok` with the question in `query`.
    @Test("A real query/response pcap becomes one ok transaction")
    func endToEndCompletedTransaction() async throws {
        let (summary, events) = try await collect(frames: [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
            PcapFixture.tcpSynFrame(),  // non-DNS noise, must be ignored
        ])

        #expect(summary.totalPackets == 3)
        #expect(summary.dnsMessages == 2)
        #expect(summary.completed == 1)
        #expect(summary.errors == 0)
        #expect(summary.unanswered == 0)
        #expect(summary.unmatched == 0)

        let event = try #require(events.first)
        #expect(event.type == "dns")
        #expect(event.status == .ok)
        #expect(event.client == Endpoint(address: "10.0.0.2", port: 54321))
        #expect(event.server == Endpoint(address: "8.8.8.8", port: 53))
        #expect(event.query?.contains("example.com") == true)
        #expect(event.response?.contains("1 answer") == true)
        #expect(event.bytesOut == 71)
        #expect(event.bytesIn == 87)
        #expect(event.durationMilliseconds != nil)

        // Structured answers (Phase 22): the A record's rendered rdata
        // and TTL ride on the event for dns.log and policy.
        #expect(event.dnsAnswers == [
            DNSAnswerInfo(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)
        ])
    }

    @Test("A lone query is reported unanswered at flush")
    func loneQueryIsUnanswered() async throws {
        let (summary, events) = try await collect(frames: [
            PcapFixture.dnsQueryFrame()
        ])
        #expect(summary.unanswered == 1)
        #expect(summary.completed == 0)
        let event = try #require(events.first)
        #expect(event.status == .unanswered)
        #expect(event.durationMilliseconds == nil)
    }

    @Test("A lone response is reported unmatched")
    func loneResponseIsUnmatched() async throws {
        let (summary, events) = try await collect(frames: [
            PcapFixture.dnsResponseFrame()
        ])
        #expect(summary.unmatched == 1)
        let event = try #require(events.first)
        #expect(event.status == .unmatched)
        #expect(event.client == Endpoint(address: "10.0.0.2", port: 54321))
        #expect(event.server == Endpoint(address: "8.8.8.8", port: 53))
    }

    @Test("Transaction events round-trip through JSON")
    func eventsEncodeAsJSON() async throws {
        let (_, events) = try await collect(frames: [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ])
        let event = try #require(events.first)

        let data = try JSONEncoder().encode(event)
        let decoded = try JSONDecoder().decode(TransactionEvent.self, from: data)
        #expect(decoded.status == event.status)
        #expect(decoded.client == event.client)
        #expect(decoded.query == event.query)
    }
}
