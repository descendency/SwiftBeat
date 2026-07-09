import Foundation
import SwiftPacket

/// A per-connection view of the reassembler's output. A
/// `ProtocolAnalyzer` is bound to one connection, so it never needs the
/// connection id or an `opened` case — the registry handles those.
public enum ConnectionStreamEvent: Sendable {
    case data(TCPDirection, Data)
    case gap(TCPDirection, Int)
    case closed(TCPCloseReason)
}

/// A protocol-specific analyzer for a single TCP connection. One
/// instance is created per connection by the registry, fed that
/// connection's reassembled byte streams, and emits `TransactionEvent`s.
///
/// Implementations are `Sendable` value types driven by injected
/// `Duration` timestamps, matching the rest of the engine, so they stay
/// deterministically testable and safe to hand across concurrency
/// domains (e.g. into a capture `Task`).
public protocol ProtocolAnalyzer: Sendable {
    /// Ports this analyzer claims by default (e.g. HTTP → 80, 8080).
    static var defaultPorts: [UInt16] { get }

    /// Whether the connection's opening client bytes look like this
    /// protocol — for dynamic protocol detection when no port matched.
    /// The default returns false (port-only dispatch).
    static func matchesContent(_ data: Data) -> Bool

    /// Creates an analyzer bound to one connection.
    init(connection: TCPConnectionID)

    /// Processes one per-connection event, emitting any completed
    /// transactions.
    mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [TransactionEvent]
}

extension ProtocolAnalyzer {
    public static func matchesContent(_ data: Data) -> Bool { false }
}

/// Routes reassembled TCP connections to protocol analyzers, creating
/// one analyzer instance per connection and retiring it when the
/// connection closes.
///
/// Dispatch is by server port first; a connection on an unregistered
/// port is held pending until its opening client bytes arrive, then
/// matched by content (`matchesContent`) — so HTTP on 8081 or TLS on
/// 9443 is still analyzed. This consumes the reassembler's
/// `TCPStreamEvent`s directly, so a collector only has to chain
/// reassembler → registry.
public struct AnalyzerRegistry: Sendable {
    typealias Factory = @Sendable (TCPConnectionID) -> any ProtocolAnalyzer

    private var factories: [UInt16: Factory] = [:]
    /// Content detectors for dynamic protocol detection, in registration
    /// order: `(does this look like my protocol?, make one)`.
    private var detectors: [(matches: @Sendable (Data) -> Bool, make: Factory)] = []
    private var active: [TCPConnectionID: any ProtocolAnalyzer] = [:]
    /// Connections opened on an unregistered port, awaiting content-based
    /// detection on their first client bytes.
    private var pending: Set<TCPConnectionID> = []

    public init() {}

    /// Registers `type` for its default ports, or for `ports` if given.
    /// Later registrations for the same port win. The analyzer's content
    /// detector (if any) is added for off-port dynamic detection.
    public mutating func register<A: ProtocolAnalyzer>(
        _ type: A.Type,
        ports: [UInt16]? = nil
    ) {
        let make: Factory = { A(connection: $0) }
        for port in ports ?? A.defaultPorts {
            factories[port] = make
        }
        detectors.append((matches: { A.matchesContent($0) }, make: make))
    }

    /// The set of ports currently claimed by some analyzer.
    public var registeredPorts: [UInt16] {
        factories.keys.sorted()
    }

    /// Connections currently under analysis.
    public var activeConnectionCount: Int {
        active.count
    }

    public mutating func observe(
        _ event: TCPStreamEvent,
        at now: Duration
    ) -> [TransactionEvent] {
        switch event {
        case .opened(let id):
            if let factory = factories[id.server.port] {
                active[id] = factory(id)
            } else if !detectors.isEmpty {
                pending.insert(id)  // decide by content on first data
            }
            return []

        case .data(let id, let direction, let data):
            // A pending (off-port) connection: detect by content on the
            // first client bytes, then dispatch this same data to it.
            if pending.contains(id) {
                guard direction == .clientToServer else { return [] }
                pending.remove(id)
                guard let make = detectors.first(where: { $0.matches(data) })?.make else {
                    return []  // not a protocol we analyze
                }
                active[id] = make(id)
            }
            guard var analyzer = active[id] else { return [] }
            let events = analyzer.handle(.data(direction, data), at: now)
            active[id] = analyzer
            return events

        case .gap(let id, let direction, let length):
            guard var analyzer = active[id] else { return [] }
            let events = analyzer.handle(.gap(direction, length), at: now)
            active[id] = analyzer
            return events

        case .closed(let id, let reason):
            pending.remove(id)
            guard var analyzer = active.removeValue(forKey: id) else { return [] }
            return analyzer.handle(.closed(reason), at: now)
        }
    }
}

/// End-of-capture totals for a registry-driven analysis session, with a
/// per-protocol transaction breakdown.
public struct AnalysisSummary: Sendable {
    public var totalPackets = 0
    public var tcpSegments = 0
    public var byType: [String: Int] = [:]
    public var errors = 0
    public var unanswered = 0
    public var unmatched = 0
    public var duration: Duration = .zero

    mutating func count(_ event: TransactionEvent) {
        switch event.status {
        case .ok:
            byType[event.type, default: 0] += 1
        case .error:
            byType[event.type, default: 0] += 1
            errors += 1
        case .unanswered:
            unanswered += 1
        case .unmatched:
            unmatched += 1
        }
    }

    public var summaryText: String {
        let total = byType.values.reduce(0, +)
        var text = String(
            format: "%d packets, %d TCP segments, %d transactions "
                + "(%d errors), %d unanswered, %d unmatched in %.2f s",
            totalPackets, tcpSegments, total, errors, unanswered, unmatched,
            duration.secondsDouble
        )
        if !byType.isEmpty {
            let breakdown = byType
                .sorted { ($0.value, $1.key) > ($1.value, $0.key) }
                .map { "\($0.key): \($0.value)" }
                .joined(separator: ", ")
            text += "\n  " + breakdown
        }
        return text
    }
}

/// The generic Phase 6 capture loop: chains the TCP reassembler into an
/// `AnalyzerRegistry`, so any registered protocol analyzer runs off one
/// packet stream. Clock is the packet timestamp (correct for replay).
public struct AnalysisCollector: Sendable {
    private let reassemblerConfiguration: TCPReassembler.Configuration
    private let registry: AnalyzerRegistry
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
        emit: (TransactionEvent) -> Void
    ) async throws -> AnalysisSummary where Source.Element == CapturedPacket {
        var reassembler = TCPReassembler(configuration: reassemblerConfiguration)
        var registry = self.registry
        var summary = AnalysisSummary()
        var origin: Date?
        var lastTimestamp: Date?

        func handle(_ streamEvents: [TCPStreamEvent], at timestamp: Date) {
            let offset = Duration.seconds(timestamp.timeIntervalSince(origin ?? timestamp))
            for streamEvent in streamEvents {
                for txn in registry.observe(streamEvent, at: offset) {
                    summary.count(txn)
                    emit(txn)
                }
            }
        }

        do {
            for try await captured in source {
                summary.totalPackets += 1
                let timestamp = captured.info.timestamp
                origin = origin ?? timestamp
                lastTimestamp = timestamp

                if let segment = TCPSegment(captured: captured, registry: decoders) {
                    summary.tcpSegments += 1
                    handle(reassembler.observe(segment, at: timestamp), at: timestamp)
                }
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        let closeTime = lastTimestamp ?? Date()
        handle(reassembler.flush(at: closeTime), at: closeTime)
        if let origin, let lastTimestamp {
            summary.duration = .seconds(lastTimestamp.timeIntervalSince(origin))
        }
        return summary
    }
}
