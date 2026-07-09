import Foundation
import SwiftPacket

/// The Phase 13 unified analysis loop. One pass over a capture drives
/// connection tracking, packet inspection, and app-layer reassembly,
/// publishing typed `NetworkEvent`s to a bus. Every transaction is
/// stamped with its connection UID and feeds its analyzer-derived
/// service back to the connection tracker, so `conn.log`, transaction
/// logs, and the detection feed all share one connection identity.
///
/// The detection engine subscribes like any other sink — it receives a
/// richer, connection-correlated stream without being changed.
public struct AnalysisEngine: Sendable {
    public struct Summary: Sendable {
        public var packets = 0
        public var inspected = 0
        public var transactions = 0
        public var connections = 0
    }

    private let registry: AnalyzerRegistry
    private let reassemblerConfiguration: TCPReassembler.Configuration
    private let connectionConfiguration: ConnectionTracker.Configuration
    private let dnsConfiguration: DNSTransactionTracker.Configuration
    private let decoders: DecoderRegistry
    /// When true, publish `.weird` events for per-packet anomalies and
    /// reassembly gaps. Off by default so `ids`/`notice` pay nothing for
    /// weird detection they don't consume.
    private let weirdDetection: Bool

    public init(
        registry: AnalyzerRegistry,
        reassemblerConfiguration: TCPReassembler.Configuration = .init(),
        connectionConfiguration: ConnectionTracker.Configuration = .init(),
        dnsConfiguration: DNSTransactionTracker.Configuration = .init(),
        decoders: DecoderRegistry = .standard,
        weirdDetection: Bool = false
    ) {
        self.registry = registry
        self.reassemblerConfiguration = reassemblerConfiguration
        self.connectionConfiguration = connectionConfiguration
        self.dnsConfiguration = dnsConfiguration
        self.decoders = decoders
        self.weirdDetection = weirdDetection
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        bus: EventBus
    ) async throws -> Summary where Source.Element == CapturedPacket {
        var reassembler = TCPReassembler(configuration: reassemblerConfiguration)
        var registry = self.registry
        var tracker = ConnectionTracker(configuration: connectionConfiguration)
        var dnsTracker = DNSTransactionTracker(configuration: dnsConfiguration)
        var summary = Summary()
        var origin: Date?
        var lastTimestamp: Date?

        do {
            for try await captured in source {
                summary.packets += 1
                let timestamp = captured.info.timestamp
                let start = origin ?? timestamp
                origin = start
                lastTimestamp = timestamp
                let offset = Duration.seconds(timestamp.timeIntervalSince(start))

                // Connection first, so the UID exists before any
                // transaction on this packet is stamped (including a
                // per-packet DNS query that also creates the connection).
                if let connectionPacket = connectionPacket(from: captured, registry: decoders) {
                    for record in tracker.observe(connectionPacket) {
                        bus.publish(.connection(record))
                    }
                }

                if let inspection = packetInspection(from: captured, registry: decoders) {
                    summary.inspected += 1
                    bus.publish(.packet(inspection))
                }

                if weirdDetection {
                    for weird in packetWeirds(from: captured, registry: decoders) {
                        bus.publish(.weird(weird))
                    }
                }

                // Paired DNS: query↔response correlated by transaction ID
                // so events carry rcode/answers, not just the query name.
                if let sample = DNSSample(captured: captured, registry: decoders) {
                    for event in dnsTracker.observe(sample, at: offset) {
                        summary.transactions += 1
                        bus.publish(.transaction(stampAndNote(event, &tracker), timestamp))
                    }
                }

                if let segment = TCPSegment(captured: captured, registry: decoders) {
                    for streamEvent in reassembler.observe(segment, at: timestamp) {
                        if weirdDetection, case let .gap(id, _, length) = streamEvent {
                            bus.publish(.weird(gapWeird(id, length, at: timestamp)))
                        }
                        for event in registry.observe(streamEvent, at: offset) {
                            summary.transactions += 1
                            bus.publish(.transaction(stampAndNote(event, &tracker), timestamp))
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
                summary.transactions += 1
                bus.publish(.transaction(stampAndNote(event, &tracker), closeTime))
            }
        }
        for event in dnsTracker.flush(at: offset) {
            summary.transactions += 1
            bus.publish(.transaction(stampAndNote(event, &tracker), closeTime))
        }
        for record in tracker.flush() {
            bus.publish(.connection(record))
        }

        summary.connections = tracker.connectionsCreated
        return summary
    }

    /// Stamps a transaction with its connection UID and reports its
    /// service back to the tracker.
    private func stampAndNote(_ event: TransactionEvent, _ tracker: inout ConnectionTracker) -> TransactionEvent {
        let key = FlowKey(transport: event.transport, between: event.client, and: event.server)
        var stamped = event
        stamped.uid = tracker.uid(for: key)
        tracker.noteService(Self.serviceName(for: event.type), for: key)
        return stamped
    }

    private static func serviceName(for type: String) -> String {
        type == "tls" ? "ssl" : type
    }

    /// A `content_gap` weird for a reassembly gap the reassembler gave
    /// up on (capture loss), attributed to the connection's endpoints.
    private func gapWeird(_ id: TCPConnectionID, _ length: Int, at timestamp: Date) -> WeirdRecord {
        WeirdRecord(
            ts: timestamp.timeIntervalSince1970,
            name: "content_gap",
            addl: "\(length) bytes missing",
            originatorAddress: id.client.address,
            originatorPort: id.client.port == 0 ? nil : id.client.port,
            responderAddress: id.server.address,
            responderPort: id.server.port == 0 ? nil : id.server.port
        )
    }
}
