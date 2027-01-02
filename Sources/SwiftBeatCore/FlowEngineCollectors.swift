import Foundation
import SwiftPacketCore
import SwiftFlowCore

// ─────────────────────────────────────────────────────────────────────
// The standalone-command collectors, reimplemented over SwiftFlow's
// decode-once `FlowEngine`. Each keeps the `run(source, emit:)` shape and
// summary type its command already consumes; only the internals changed
// from SwiftBeat's own analyzers/trackers to the library's.
// ─────────────────────────────────────────────────────────────────────

/// Every TCP analyzer of SwiftFlow, for the commands that report transactions.
/// Mail, FTP, LDAP and database sessions can turn to TLS after a request in the
/// clear, and only their own analyzers see that. The engine tracks DNS over UDP itself,
/// so only DNS over TCP needs an analyzer. The same goes for SIP and syslog.
///
/// - Parameters:
///   - secrets: what opens encrypted connections.
///   - files: where to save the files of connections. `nil` saves none.
func standardAnalyzers(
    secrets: SessionSecrets = SessionSecrets(), files: FileStore? = nil
) -> SwiftFlowCore.AnalyzerRegistry {
    var registry = SwiftFlowCore.AnalyzerRegistry(fileOptions: SwiftFlowCore.FileOptions(store: files))
    // Both match the opening of HTTP/2, so the more exact one comes first.
    registry.register(SwiftFlowCore.HTTP2ConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.HTTPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.TLSConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.SSHConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.RESPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.MySQLConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.PostgreSQLConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.DNSTCPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.SMTPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.IMAPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.POP3ConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.FTPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.SMB2ConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.LDAPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.KerberosConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.SIPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.SyslogConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.ModbusConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.DNP3ConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.RDPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.BGPConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.MQTTConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.RFBConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.IRCConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.XMPPConnectionAnalyzer.self)
    registry.registerTACACS(secret: nil)
    registry.register(SwiftFlowCore.TelnetConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.RloginConnectionAnalyzer.self)
    // After syslog, which has the same port and which it reads as well.
    registry.register(SwiftFlowCore.RSHConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.RPCConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.NetBIOSSessionAnalyzer.self)
    registry.register(SwiftFlowCore.IdentConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.FingerConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.BitTorrentConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.GnutellaConnectionAnalyzer.self)
    registry.register(SwiftFlowCore.NCPConnectionAnalyzer.self)
    // Last, since these replace the analyzers above that read no secrets.
    registry.register(secrets: secrets)
    return registry
}

// MARK: - Transactions (http / tls / monitor)

/// End-of-capture totals for a registry-driven analysis session, with a
/// per-protocol transaction breakdown.
public struct AnalysisSummary: Sendable {
    public var totalPackets = 0
    /// Frames with a link layer or protocol that the decoder does not know.
    public var unread = UnreadFrames()
    public var transactions = 0
    public var byType: [String: Int] = [:]
    public var errors = 0
    public var unanswered = 0
    public var unmatched = 0
    public var duration: Duration = .zero

    mutating func count(_ event: TransactionEvent) {
        transactions += 1
        switch event.status {
        case .ok: byType[event.type, default: 0] += 1
        case .error: byType[event.type, default: 0] += 1; errors += 1
        case .unanswered: unanswered += 1
        case .unmatched: unmatched += 1
        }
    }

    public var summaryText: String {
        let total = byType.values.reduce(0, +)
        var text = String(
            format: "%d packets, %d transactions (%d errors), %d unanswered, %d unmatched in %.2f s",
            totalPackets, total + unanswered + unmatched, errors, unanswered, unmatched,
            duration.secondsDouble
        )
        if !byType.isEmpty {
            let breakdown = byType.sorted { ($0.value, $1.key) > ($1.value, $0.key) }
                .map { "\($0.key): \($0.value)" }.joined(separator: ", ")
            text += "\n  " + breakdown
        }
        return text
    }
}

/// Runs the full app-layer analysis over a capture, emitting every
/// completed `TransactionEvent`. Backed by `FlowEngine`.
public struct AnalysisCollector: Sendable {
    private let idleTimeout: Duration

    public init(idleTimeout: Duration = .seconds(30)) {
        self.idleTimeout = idleTimeout
    }

    public func run<Source: AsyncSequence & Sendable>(
        _ source: Source,
        emit: @escaping @Sendable (TransactionEvent) -> Void
    ) async throws -> AnalysisSummary where Source.Element == CapturedPacket {
        let tally = TransactionTally()
        var bus = SwiftFlowCore.FlowEventBus()
        bus.subscribe { event in
            if case let .transaction(tx, _) = event {
                let mapped = TransactionEvent(transaction: tx)
                tally.count(mapped)
                emit(mapped)
            }
        }
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: standardAnalyzers(),
            configuration: .init(reassembler: .init(idleTimeout: idleTimeout), packetEvents: false)
        )
        let flow = try await engine.run(source, bus: bus)
        var summary = tally.summary
        summary.totalPackets = flow.packets
        summary.unread = flow.unread
        summary.duration = flow.duration
        return summary
    }
}

/// A reference-typed tally captured by the serial bus handler.
private final class TransactionTally: @unchecked Sendable {
    private(set) var summary = AnalysisSummary()
    func count(_ event: TransactionEvent) { summary.count(event) }
}

// MARK: - DNS (dns)

/// End-of-capture totals for a DNS transaction session.
public struct DNSSummary: Sendable {
    public var totalPackets = 0
    /// Frames with a link layer or protocol that the decoder does not know.
    public var unread = UnreadFrames()
    public var completed = 0
    public var errors = 0
    public var unanswered = 0
    public var unmatched = 0
    public var duration: Duration = .zero

    mutating func count(_ event: TransactionEvent) {
        switch event.status {
        case .ok: completed += 1
        case .error: completed += 1; errors += 1
        case .unanswered: unanswered += 1
        case .unmatched: unmatched += 1
        }
    }

    public var summaryText: String {
        String(
            format: "%d packets: %d transactions (%d errors), %d unanswered, %d unmatched in %.2f s",
            totalPackets, completed, errors, unanswered, unmatched, duration.secondsDouble
        )
    }
}

/// Correlates DNS queries with responses, emitting `dns` transactions.
/// Backed by `FlowEngine`'s DNS tracker.
public struct DNSTransactionCollector: Sendable {
    private let timeout: Duration

    public init(timeout: Duration = .seconds(10)) {
        self.timeout = timeout
    }

    public func run<Source: AsyncSequence & Sendable>(
        _ source: Source,
        emit: @escaping @Sendable (TransactionEvent) -> Void
    ) async throws -> DNSSummary where Source.Element == CapturedPacket {
        let tally = DNSTally()
        var bus = SwiftFlowCore.FlowEventBus()
        bus.subscribe { event in
            if case let .transaction(tx, _) = event, tx.type == "dns" {
                let mapped = TransactionEvent(transaction: tx)
                tally.count(mapped)
                emit(mapped)
            }
        }
        var analyzers = SwiftFlowCore.AnalyzerRegistry()
        analyzers.register(SwiftFlowCore.DNSTCPConnectionAnalyzer.self)
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: analyzers,
            configuration: .init(dns: .init(timeout: timeout), packetEvents: false)
        )
        let flow = try await engine.run(source, bus: bus)
        var summary = tally.summary
        summary.totalPackets = flow.packets
        summary.unread = flow.unread
        summary.duration = flow.duration
        return summary
    }
}

private final class DNSTally: @unchecked Sendable {
    private(set) var summary = DNSSummary()
    func count(_ event: TransactionEvent) { summary.count(event) }
}

// MARK: - Connections (conn)

/// End-of-capture totals for a connection-collection session.
public struct ConnectionSummary: Sendable {
    public var totalPackets = 0
    /// Frames with a link layer or protocol that the decoder does not know.
    public var unread = UnreadFrames()
    public var connections = 0

    public var summaryText: String {
        "\(totalPackets) packets, \(connections) connections."
    }
}

/// Tracks bidirectional connections and emits Zeek-style `conn.log`
/// records as they close. Backed by `FlowEngine`'s flow table.
public struct ConnectionCollector: Sendable {
    private let inactivityTimeout: Duration

    public init(inactivityTimeout: Duration = .seconds(60)) {
        self.inactivityTimeout = inactivityTimeout
    }

    public func run<Source: AsyncSequence & Sendable>(
        _ source: Source,
        emit: @escaping @Sendable (ConnectionRecord) -> Void
    ) async throws -> ConnectionSummary where Source.Element == CapturedPacket {
        var bus = SwiftFlowCore.FlowEventBus()
        bus.subscribe { event in
            if case let .flow(flow) = event { emit(ConnectionRecord(flow: flow)) }
        }
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: standardAnalyzers(),
            configuration: .init(
                flowTable: .init(inactivityTimeout: inactivityTimeout),
                packetEvents: false
            )
        )
        let flow = try await engine.run(source, bus: bus)
        return ConnectionSummary(totalPackets: flow.packets, unread: flow.unread, connections: flow.flows)
    }
}

// MARK: - Flows (flows)

/// End-of-capture totals for a flow-collection session.
public struct FlowSummary: Sendable {
    public var totalPackets = 0
    /// Frames with a link layer or protocol that the decoder does not know.
    public var unread = UnreadFrames()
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

/// Aggregates packets into bidirectional flows, re-reporting active
/// flows every `reportInterval` (cumulative counts) and emitting a final
/// record when a flow times out or the capture ends. Backed by
/// `FlowEngine`'s `.activeFlows` cadence and `.flow` events; times are
/// capture-relative (packet timestamps), so replaying a pcap reports the
/// window the traffic actually spanned.
public struct FlowCollector: Sendable {
    private let reportInterval: Duration
    private let timeout: Duration

    public init(
        reportInterval: Duration = .seconds(10),
        timeout: Duration = .seconds(30)
    ) {
        self.reportInterval = reportInterval
        self.timeout = timeout
    }

    public func run<Source: AsyncSequence & Sendable>(
        _ source: Source,
        emit: @escaping @Sendable (FlowRecord) -> Void
    ) async throws -> FlowSummary where Source.Element == CapturedPacket {
        let tally = FlowTally()
        var bus = SwiftFlowCore.FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .packet(let summary):
                // The first IP packet anchors the capture origin every
                // record's offsets are relative to. (A flow can't close
                // before the packet that would expire it is seen, so the
                // origin is always set before the first `.flow` event.)
                tally.notePacket(at: summary.time)
            case .activeFlows(let flows, _):
                for flow in flows {
                    emit(FlowRecord(flow: flow, origin: tally.origin, status: .active))
                }
            case .flow(let flow):
                emit(FlowRecord(flow: flow, origin: tally.origin, status: .closed))
            default:
                break
            }
        }
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: SwiftFlowCore.AnalyzerRegistry(),
            configuration: .init(
                flowTable: .init(inactivityTimeout: timeout),
                activeFlowInterval: reportInterval
            )
        )
        let flow = try await engine.run(source, bus: bus)
        return FlowSummary(
            totalPackets: flow.packets,
            unread: flow.unread,
            trackedPackets: tally.trackedPackets,
            distinctFlows: flow.flows,
            duration: flow.duration
        )
    }
}

private final class FlowTally: @unchecked Sendable {
    private(set) var trackedPackets = 0
    private(set) var origin: Date?

    func notePacket(at time: SwiftFlowCore.CaptureTime) {
        trackedPackets += 1
        if origin == nil {
            origin = time.wallClock.addingTimeInterval(-time.offset.secondsDouble)
        }
    }
}

extension FlowRecord {
    /// Renders a SwiftFlow flow as a `flows`-command record, with times
    /// as offsets from the capture origin.
    init(flow: SwiftFlowCore.Flow, origin: Date?, status: Status) {
        let firstSeen = origin.map { flow.start.timeIntervalSince($0) } ?? 0
        self.init(
            transport: flow.transport.name,
            source: Endpoint(
                address: flow.originator.address.description,
                port: flow.reportedOriginatorPort
            ),
            destination: Endpoint(
                address: flow.responder.address.description,
                port: flow.reportedResponderPort
            ),
            packetsOut: flow.originatorPackets,
            bytesOut: flow.originatorIPBytes,
            packetsIn: flow.responderPackets,
            bytesIn: flow.responderIPBytes,
            firstSeenSeconds: firstSeen,
            lastSeenSeconds: firstSeen + flow.duration,
            status: status
        )
    }
}

// MARK: - TCP reassembly (tcp)

/// The stream-event vocabulary is SwiftFlow's — same shape SwiftBeat's
/// reassembler used (`opened`/`data`/`gap`/`closed`), re-exported under
/// the names the `tcp` command and its tests already speak.
public typealias TCPStreamEvent = SwiftFlowCore.TCPStreamEvent
public typealias TCPConnectionID = SwiftFlowCore.TCPConnectionID
public typealias TCPDirection = SwiftFlowCore.StreamDirection
public typealias TCPCloseReason = SwiftFlowCore.StreamCloseReason

/// End-of-capture totals for a reassembly session.
public struct TCPSummary: Sendable {
    public var totalPackets = 0
    /// Frames with a link layer or protocol that the decoder does not know.
    public var unread = UnreadFrames()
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
            connections += 1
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

/// Reassembles TCP connections into ordered byte streams, emitting the
/// reassembler's lifecycle + data events. Backed by `FlowEngine`'s
/// `.stream` feed (`streamEvents: true`).
public struct TCPReassemblyCollector: Sendable {
    private let idleTimeout: Duration

    public init(idleTimeout: Duration = .seconds(60)) {
        self.idleTimeout = idleTimeout
    }

    public func run<Source: AsyncSequence & Sendable>(
        _ source: Source,
        emit: @escaping @Sendable (TCPStreamEvent) -> Void
    ) async throws -> TCPSummary where Source.Element == CapturedPacket {
        let tally = TCPTally()
        var bus = SwiftFlowCore.FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .packet(let summary) where summary.transport == .tcp:
                tally.noteSegment()
            case .stream(let streamEvent, _):
                tally.count(streamEvent)
                emit(streamEvent)
            default:
                break
            }
        }
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: SwiftFlowCore.AnalyzerRegistry(),
            configuration: .init(
                reassembler: .init(idleTimeout: idleTimeout),
                streamEvents: true
            )
        )
        let flow = try await engine.run(source, bus: bus)
        var summary = tally.summary
        summary.totalPackets = flow.packets
        summary.unread = flow.unread
        summary.duration = flow.duration
        return summary
    }
}

private final class TCPTally: @unchecked Sendable {
    private(set) var summary = TCPSummary()
    func noteSegment() { summary.tcpSegments += 1 }
    func count(_ event: TCPStreamEvent) { summary.count(event) }
}
