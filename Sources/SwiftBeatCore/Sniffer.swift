import SwiftPacketCore

/// Statistics accumulated over one capture session.
public struct CaptureReport: Sendable {
    public var packetCount = 0
    public var byteCount = 0
    public var duration: Duration = .zero
    /// Packets counted by their highest decoded layer ("DNS": 12, …).
    public var topLayerCounts: [String: Int] = [:]

    public var summaryText: String {
        let seconds = duration.secondsDouble
        var lines = [
            String(
                format: "%d packets, %d bytes in %.2f s",
                packetCount, byteCount, seconds
            )
        ]
        let breakdown = topLayerCounts.sorted {
            ($0.value, $1.key) > ($1.value, $0.key)
        }
        for (layer, count) in breakdown {
            lines.append("  \(layer): \(count)")
        }
        return lines.joined(separator: "\n")
    }
}

/// The Phase 1 capture engine.
///
/// Consumes any async sequence of `CapturedPacket` — a `PcapFileReader`
/// and a `LiveCapture` both qualify — so live capture and deterministic
/// pcap-fixture tests share this exact code path.
///
/// Cancellation is graceful: cancelling the surrounding task ends the
/// loop and the report for everything captured so far is still
/// returned.
public struct Sniffer {
    public struct Configuration: Sendable {
        /// Stop after this many packets (`nil` = run until the source
        /// ends or the task is cancelled).
        public var maxPackets: Int?

        public init(maxPackets: Int? = nil) {
            self.maxPackets = maxPackets
        }
    }

    private let configuration: Configuration
    private let formatter: PacketLineFormatter

    public init(
        configuration: Configuration = Configuration(),
        formatter: PacketLineFormatter = PacketLineFormatter()
    ) {
        self.configuration = configuration
        self.formatter = formatter
    }

    /// Runs the capture loop, invoking `emit` with one formatted line
    /// per packet.
    public func run<Source: AsyncSequence>(
        _ source: Source,
        emit: (String) -> Void
    ) async throws -> CaptureReport where Source.Element == CapturedPacket {
        let clock = ContinuousClock()
        let start = clock.now
        var report = CaptureReport()

        if let max = configuration.maxPackets, max <= 0 {
            report.duration = clock.now - start
            return report
        }

        do {
            for try await captured in source {
                let record = formatter.record(
                    index: report.packetCount + 1,
                    for: captured
                )
                emit(record.line)

                report.packetCount += 1
                report.byteCount += record.bytes
                report.topLayerCounts[record.topLayer, default: 0] += 1

                if let max = configuration.maxPackets,
                   report.packetCount >= max {
                    break
                }
                if Task.isCancelled {
                    break
                }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): keep what we have.
        }

        report.duration = clock.now - start
        return report
    }
}
