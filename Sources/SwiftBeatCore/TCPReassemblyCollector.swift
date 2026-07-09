import Foundation
import SwiftPacket

/// End-of-capture totals for a reassembly session.
public struct TCPSummary: Sendable {
    public var totalPackets = 0
    public var tcpSegments = 0
    public var connections = 0
    public var closedClean = 0
    public var reset = 0
    public var timedOut = 0
    public var captureEnded = 0
    public var gaps = 0
    public var bytesReassembled = 0
    public var duration: Duration = .zero

    mutating func count(_ event: TCPStreamEvent) {
        switch event {
        case .opened:
            break
        case .data(_, _, let data):
            bytesReassembled += data.count
        case .gap:
            gaps += 1
        case .closed(_, let reason):
            switch reason {
            case .finished: closedClean += 1
            case .reset: reset += 1
            case .timedOut: timedOut += 1
            case .captureEnded: captureEnded += 1
            }
        }
    }

    public var summaryText: String {
        String(
            format: "%d packets, %d TCP segments, %d connections "
                + "(%d clean, %d reset, %d timed out, %d still open), "
                + "%d bytes reassembled, %d gaps in %.2f s",
            totalPackets, tcpSegments, connections,
            closedClean, reset, timedOut, captureEnded,
            bytesReassembled, gaps, duration.secondsDouble
        )
    }
}

/// The Phase 4 capture loop, same shape as the earlier collectors, but
/// its clock is the packet timestamp (`CapturedPacket.info.timestamp`)
/// rather than wall time — so idle timeouts and durations reflect when
/// the traffic actually happened, which matters when replaying files.
public struct TCPReassemblyCollector {
    private let reassemblerConfiguration: TCPReassembler.Configuration
    private let registry: DecoderRegistry

    public init(
        reassemblerConfiguration: TCPReassembler.Configuration = .init(),
        registry: DecoderRegistry = .standard
    ) {
        self.reassemblerConfiguration = reassemblerConfiguration
        self.registry = registry
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        emit: (TCPStreamEvent) -> Void
    ) async throws -> TCPSummary where Source.Element == CapturedPacket {
        var reassembler = TCPReassembler(configuration: reassemblerConfiguration)
        var summary = TCPSummary()
        var firstTimestamp: Date?
        var lastTimestamp: Date?

        func handle(_ events: [TCPStreamEvent]) {
            for event in events {
                summary.count(event)
                emit(event)
            }
        }

        do {
            for try await captured in source {
                summary.totalPackets += 1
                let timestamp = captured.info.timestamp
                firstTimestamp = firstTimestamp ?? timestamp
                lastTimestamp = timestamp

                if let segment = TCPSegment(captured: captured, registry: registry) {
                    summary.tcpSegments += 1
                    handle(reassembler.observe(segment, at: timestamp))
                }
                if Task.isCancelled {
                    break
                }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        let closeTime = lastTimestamp ?? Date()
        handle(reassembler.flush(at: closeTime))
        summary.connections = reassembler.connectionsOpened
        if let first = firstTimestamp, let last = lastTimestamp {
            summary.duration = .seconds(last.timeIntervalSince(first))
        }
        return summary
    }
}
