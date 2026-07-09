import Foundation
import SwiftPacket

/// Drives one capture stream through both detection paths at once:
/// every packet becomes a `PacketInspection` (for header/payload rules),
/// and reassembled TCP connections plus DNS queries become
/// `TransactionEvent`s carrying app-layer buffers (for content rules on
/// `http.uri`, `dns.query`, `tls.sni`, …).
///
/// It hands results to callbacks rather than knowing about the engine,
/// keeping the SwiftPacket-facing capture loop in core while alert
/// generation stays in the detection layer.
public struct DetectionDriver: Sendable {
    public struct Stats: Sendable {
        public var packets = 0
        public var inspected = 0
        public var transactions = 0
    }

    private let registry: AnalyzerRegistry
    private let reassemblerConfiguration: TCPReassembler.Configuration
    private let decoders: DecoderRegistry

    public init(
        registry: AnalyzerRegistry,
        reassemblerConfiguration: TCPReassembler.Configuration = .init(),
        decoders: DecoderRegistry = .standard
    ) {
        self.registry = registry
        self.reassemblerConfiguration = reassemblerConfiguration
        self.decoders = decoders
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        onPacket: (PacketInspection) -> Void,
        onTransaction: (TransactionEvent, Date) -> Void
    ) async throws -> Stats where Source.Element == CapturedPacket {
        var reassembler = TCPReassembler(configuration: reassemblerConfiguration)
        var registry = self.registry
        var stats = Stats()
        var origin: Date?
        var lastTimestamp: Date?

        do {
            for try await captured in source {
                stats.packets += 1
                let timestamp = captured.info.timestamp
                let start = origin ?? timestamp
                origin = start
                lastTimestamp = timestamp
                let offset = Duration.seconds(timestamp.timeIntervalSince(start))

                if let inspection = packetInspection(from: captured, registry: decoders) {
                    stats.inspected += 1
                    onPacket(inspection)
                }
                if let dns = dnsDetectionEvent(from: captured, registry: decoders) {
                    stats.transactions += 1
                    onTransaction(dns, timestamp)
                }
                if let segment = TCPSegment(captured: captured, registry: decoders) {
                    for streamEvent in reassembler.observe(segment, at: timestamp) {
                        for event in registry.observe(streamEvent, at: offset) {
                            stats.transactions += 1
                            onTransaction(event, timestamp)
                        }
                    }
                }
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        let closeTime = lastTimestamp ?? Date()
        let offset = Duration.seconds(closeTime.timeIntervalSince(origin ?? closeTime))
        for streamEvent in reassembler.flush(at: closeTime) {
            for event in registry.observe(streamEvent, at: offset) {
                stats.transactions += 1
                onTransaction(event, closeTime)
            }
        }
        return stats
    }
}
