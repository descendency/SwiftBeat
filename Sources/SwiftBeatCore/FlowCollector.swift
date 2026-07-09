import SwiftPacket

/// End-of-capture totals for a flow-collection session.
public struct FlowSummary: Sendable {
    public var totalPackets = 0
    /// Packets that carried an IP layer and were attributed to a flow.
    public var trackedPackets = 0
    public var distinctFlows = 0
    public var duration: Duration = .zero

    public var summaryText: String {
        let untracked = totalPackets - trackedPackets
        var text = String(
            format: "%d packets (%d non-IP ignored), %d flows in %.2f s",
            totalPackets, untracked, distinctFlows, duration.secondsDouble
        )
        if untracked == 0 {
            text = String(
                format: "%d packets, %d flows in %.2f s",
                totalPackets, distinctFlows, duration.secondsDouble
            )
        }
        return text
    }
}

/// The Phase 2 capture loop: consumes any async sequence of
/// `CapturedPacket` (live capture or pcap file, exactly like
/// `Sniffer`), feeds a `FlowTracker`, and emits flow records as they
/// become due plus final records at the end.
///
/// Cancellation is graceful: remaining flows are flushed and the
/// summary is still returned.
public struct FlowCollector {
    private let trackerConfiguration: FlowTracker.Configuration
    private let registry: DecoderRegistry

    public init(
        trackerConfiguration: FlowTracker.Configuration = .init(),
        registry: DecoderRegistry = .standard
    ) {
        self.trackerConfiguration = trackerConfiguration
        self.registry = registry
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        emit: (FlowRecord) -> Void
    ) async throws -> FlowSummary where Source.Element == CapturedPacket {
        let clock = ContinuousClock()
        let origin = clock.now
        var tracker = FlowTracker(configuration: trackerConfiguration)
        var summary = FlowSummary()

        do {
            for try await captured in source {
                summary.totalPackets += 1
                if let sample = FlowSample(captured: captured, registry: registry) {
                    summary.trackedPackets += 1
                    let due = tracker.observe(sample, at: clock.now - origin)
                    due.forEach(emit)
                }
                if Task.isCancelled {
                    break
                }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        tracker.flush(at: clock.now - origin).forEach(emit)
        summary.distinctFlows = tracker.flowsCreated
        summary.duration = clock.now - origin
        return summary
    }
}
