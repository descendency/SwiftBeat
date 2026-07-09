import Testing
@testable import SwiftBeatCore

@Suite("Flow tracker")
struct FlowTrackerTests {
    private let client = Endpoint(address: "10.0.0.2", port: 54321)
    private let server = Endpoint(address: "8.8.8.8", port: 53)

    private var key: FlowKey {
        FlowKey(transport: "udp", between: client, and: server)
    }

    private func sample(from source: Endpoint, bytes: Int) -> FlowSample {
        FlowSample(key: key, sourceEndpoint: source, bytes: bytes)
    }

    /// A tracker whose periodic/timeout machinery stays out of the way.
    private func quietTracker() -> FlowTracker {
        FlowTracker(configuration: .init(
            reportInterval: .seconds(100_000),
            timeout: .seconds(100_000)
        ))
    }

    @Test("Both directions aggregate into one flow, initiator's perspective")
    func bidirectionalAggregation() {
        var tracker = quietTracker()
        #expect(tracker.observe(sample(from: client, bytes: 100), at: .zero).isEmpty)
        #expect(tracker.observe(sample(from: server, bytes: 200), at: .seconds(1)).isEmpty)
        #expect(tracker.observe(sample(from: client, bytes: 50), at: .seconds(2)).isEmpty)

        let records = tracker.flush(at: .seconds(3))
        #expect(records.count == 1)
        guard let record = records.first else { return }
        #expect(record.source == client)
        #expect(record.destination == server)
        #expect(record.packetsOut == 2)
        #expect(record.bytesOut == 150)
        #expect(record.packetsIn == 1)
        #expect(record.bytesIn == 200)
        #expect(record.firstSeenSeconds == 0)
        #expect(record.lastSeenSeconds == 2)
        #expect(record.status == .closed)
    }

    @Test("Key normalization: either endpoint order yields the same flow")
    func keyNormalization() {
        let forward = FlowKey(transport: "udp", between: client, and: server)
        let reverse = FlowKey(transport: "udp", between: server, and: client)
        #expect(forward == reverse)
    }

    @Test("Active flows are re-reported once the interval elapses")
    func periodicReporting() {
        var tracker = FlowTracker(configuration: .init(
            reportInterval: .seconds(10),
            timeout: .seconds(100_000)
        ))
        #expect(tracker.observe(sample(from: client, bytes: 10), at: .zero).isEmpty)
        #expect(tracker.observe(sample(from: server, bytes: 20), at: .seconds(5)).isEmpty)

        let due = tracker.observe(sample(from: client, bytes: 30), at: .seconds(10))
        #expect(due.count == 1)
        guard let snapshot = due.first else { return }
        #expect(snapshot.status == .active)
        // Cumulative counts, including the packet that triggered it.
        #expect(snapshot.packetsOut == 2)
        #expect(snapshot.bytesOut == 40)
        #expect(snapshot.packetsIn == 1)
        #expect(snapshot.bytesIn == 20)

        // The flow stays live after a snapshot.
        #expect(tracker.activeFlowCount == 1)
    }

    @Test("Idle flows expire when later traffic arrives")
    func timeoutExpiry() {
        var tracker = FlowTracker(configuration: .init(
            reportInterval: .seconds(100_000),
            timeout: .seconds(30)
        ))
        _ = tracker.observe(sample(from: client, bytes: 100), at: .zero)

        // A packet on a different flow, 31 s later, sweeps the idle one.
        let otherClient = Endpoint(address: "10.0.0.9", port: 40000)
        let otherServer = Endpoint(address: "1.1.1.1", port: 443)
        let otherKey = FlowKey(transport: "tcp", between: otherClient, and: otherServer)
        let due = tracker.observe(
            FlowSample(key: otherKey, sourceEndpoint: otherClient, bytes: 60),
            at: .seconds(31)
        )

        #expect(due.count == 1)
        #expect(due.first?.status == .closed)
        #expect(due.first?.source == client)
        #expect(tracker.activeFlowCount == 1)
        #expect(tracker.flowsCreated == 2)
    }

    @Test("Flush closes every remaining flow exactly once")
    func flushClosesEverything() {
        var tracker = quietTracker()
        _ = tracker.observe(sample(from: client, bytes: 10), at: .zero)

        let otherClient = Endpoint(address: "10.0.0.9", port: 40000)
        let otherServer = Endpoint(address: "1.1.1.1", port: 443)
        let otherKey = FlowKey(transport: "tcp", between: otherClient, and: otherServer)
        _ = tracker.observe(
            FlowSample(key: otherKey, sourceEndpoint: otherClient, bytes: 20),
            at: .seconds(1)
        )

        let records = tracker.flush(at: .seconds(2))
        #expect(records.count == 2)
        #expect(records.allSatisfy { $0.status == .closed })
        #expect(tracker.activeFlowCount == 0)
        #expect(tracker.flush(at: .seconds(3)).isEmpty)
    }
}
