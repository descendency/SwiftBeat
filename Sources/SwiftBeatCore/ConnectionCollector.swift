import SwiftPacket

/// End-of-capture totals for a connection-collection session.
public struct ConnectionSummary: Sendable {
    public var totalPackets = 0
    /// Packets that carried an IP layer and were attributed to a connection.
    public var trackedPackets = 0
    public var connections = 0

    public var summaryText: String {
        let untracked = totalPackets - trackedPackets
        if untracked == 0 {
            return "\(totalPackets) packets, \(connections) connections."
        }
        return "\(totalPackets) packets (\(untracked) non-IP ignored), \(connections) connections."
    }
}

/// The Phase 12 capture loop: consumes any async sequence of
/// `CapturedPacket` (live capture or pcap file), feeds a
/// `ConnectionTracker`, and emits `conn.log` records as connections
/// close plus final records at the end.
///
/// Connection state is derived from packet timestamps, not a wall
/// clock, so durations reflect the capture. Cancellation is graceful:
/// remaining connections are flushed and the summary is still returned.
public struct ConnectionCollector {
    private let configuration: ConnectionTracker.Configuration
    private let registry: DecoderRegistry

    public init(
        configuration: ConnectionTracker.Configuration = .init(),
        registry: DecoderRegistry = .standard
    ) {
        self.configuration = configuration
        self.registry = registry
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        emit: (ConnectionRecord) -> Void
    ) async throws -> ConnectionSummary where Source.Element == CapturedPacket {
        var tracker = ConnectionTracker(configuration: configuration)
        var summary = ConnectionSummary()

        do {
            for try await captured in source {
                summary.totalPackets += 1
                if let packet = connectionPacket(from: captured, registry: registry) {
                    summary.trackedPackets += 1
                    tracker.observe(packet).forEach(emit)
                }
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        tracker.flush().forEach(emit)
        summary.connections = tracker.connectionsCreated
        return summary
    }
}
