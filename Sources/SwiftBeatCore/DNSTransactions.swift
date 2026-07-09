import SwiftPacket

/// The transaction-relevant facts from one DNS packet.
public struct DNSSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: Endpoint
    public let message: DNSMessageView
    public let bytes: Int

    init(
        flowKey: FlowKey,
        sourceEndpoint: Endpoint,
        message: DNSMessageView,
        bytes: Int
    ) {
        self.flowKey = flowKey
        self.sourceEndpoint = sourceEndpoint
        self.message = message
        self.bytes = bytes
    }

    /// Extracts a sample, or nil when the packet carries no DNS layer
    /// (or no IP layer to key it by). Decodes exactly once.
    public init?(captured: CapturedPacket, registry: DecoderRegistry) {
        let packet = captured.decoded(using: registry)
        guard
            let flow = FlowSample(packet: packet, bytes: captured.byteCount),
            let message = dnsMessageView(from: packet)
        else {
            return nil
        }
        self.init(
            flowKey: flow.key,
            sourceEndpoint: flow.sourceEndpoint,
            message: message,
            bytes: flow.bytes
        )
    }
}

/// The Phase 3 correlator: matches DNS queries to responses by
/// (bidirectional 5-tuple, transaction ID) and emits `TransactionEvent`s.
///
/// Like `FlowTracker`, this is a pure value type driven by injected
/// timestamps, so timeout behavior is deterministically testable.
///
/// Semantics:
/// - Query then matching response → one `.ok` or `.error` event with
///   request→response latency.
/// - Query with no response within the timeout → `.unanswered`
///   (swept when later traffic arrives, or at flush).
/// - Response with no pending query → `.unmatched`.
/// - A retransmitted query adds to `bytesOut` but keeps the original
///   request time, so latency measures from the first attempt.
public struct DNSTransactionTracker {
    public struct Configuration: Sendable {
        /// A query unanswered for this long is emitted as `.unanswered`.
        public var timeout: Duration

        public init(timeout: Duration = .seconds(10)) {
            self.timeout = timeout
        }
    }

    private struct Key: Hashable {
        let flow: FlowKey
        let id: UInt16
    }

    private struct Pending {
        let client: Endpoint
        let server: Endpoint
        let query: String?
        let queryName: String?
        var bytesOut: Int
        let requestTime: Duration
    }

    private let configuration: Configuration
    private var pending: [Key: Pending] = [:]

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Queries currently awaiting a response.
    public var pendingCount: Int {
        pending.count
    }

    public mutating func observe(
        _ sample: DNSSample,
        at now: Duration
    ) -> [TransactionEvent] {
        var events = sweepExpired(at: now)
        let key = Key(flow: sample.flowKey, id: sample.message.transactionID)

        if sample.message.isResponse {
            if let request = pending.removeValue(forKey: key) {
                events.append(completedEvent(request: request, response: sample, at: now))
            } else {
                events.append(unmatchedEvent(response: sample, at: now))
            }
        } else {
            if var request = pending[key] {
                // Retransmission: accumulate bytes, keep first timestamp.
                request.bytesOut += sample.bytes
                pending[key] = request
            } else {
                let responder = sample.flowKey.a == sample.sourceEndpoint
                    ? sample.flowKey.b
                    : sample.flowKey.a
                pending[key] = Pending(
                    client: sample.sourceEndpoint,
                    server: responder,
                    query: sample.message.questionSummary,
                    queryName: sample.message.queryName,
                    bytesOut: sample.bytes,
                    requestTime: now
                )
            }
        }
        return events
    }

    /// Emits `.unanswered` for everything still pending (end of capture).
    public mutating func flush(at now: Duration) -> [TransactionEvent] {
        let events = pending.values
            .map(unansweredEvent(request:))
            .sorted { $0.startSeconds < $1.startSeconds }
        pending.removeAll()
        return events
    }

    private mutating func sweepExpired(at now: Duration) -> [TransactionEvent] {
        let expiredKeys = pending.filter {
            now - $0.value.requestTime > configuration.timeout
        }.keys

        var events: [TransactionEvent] = []
        for key in expiredKeys {
            if let request = pending.removeValue(forKey: key) {
                events.append(unansweredEvent(request: request))
            }
        }
        return events.sorted { $0.startSeconds < $1.startSeconds }
    }

    /// The `dns.query` detection buffer for an emitted event.
    private func queryBuffer(_ name: String?) -> [TransactionField: [UInt8]] {
        guard let name, !name.isEmpty else { return [:] }
        return [.dnsQuery: Array(name.utf8)]
    }

    private func completedEvent(
        request: Pending,
        response: DNSSample,
        at now: Duration
    ) -> TransactionEvent {
        var event = TransactionEvent(
            type: "dns",
            transport: response.flowKey.transport,
            client: request.client,
            server: request.server,
            startSeconds: request.requestTime.secondsDouble,
            durationMilliseconds: (now - request.requestTime).secondsDouble * 1000,
            status: response.message.isError ? .error : .ok,
            query: request.query,
            response: response.message.responseSummary,
            bytesOut: request.bytesOut,
            bytesIn: response.bytes,
            inspectionFields: queryBuffer(request.queryName)
        )
        event.dnsAnswers = response.message.answers
        return event
    }

    private func unansweredEvent(request: Pending) -> TransactionEvent {
        TransactionEvent(
            type: "dns",
            transport: "udp",
            client: request.client,
            server: request.server,
            startSeconds: request.requestTime.secondsDouble,
            durationMilliseconds: nil,
            status: .unanswered,
            query: request.query,
            response: nil,
            bytesOut: request.bytesOut,
            bytesIn: 0,
            inspectionFields: queryBuffer(request.queryName)
        )
    }

    private func unmatchedEvent(
        response: DNSSample,
        at now: Duration
    ) -> TransactionEvent {
        // The response's destination is the client we never saw ask.
        let client = response.flowKey.a == response.sourceEndpoint
            ? response.flowKey.b
            : response.flowKey.a
        var event = TransactionEvent(
            type: "dns",
            transport: response.flowKey.transport,
            client: client,
            server: response.sourceEndpoint,
            startSeconds: now.secondsDouble,
            durationMilliseconds: nil,
            status: .unmatched,
            query: response.message.questionSummary,
            response: response.message.responseSummary,
            bytesOut: 0,
            bytesIn: response.bytes,
            inspectionFields: queryBuffer(response.message.queryName)
        )
        event.dnsAnswers = response.message.answers
        return event
    }
}

/// End-of-capture totals for a DNS transaction session.
public struct DNSSummary: Sendable {
    public var totalPackets = 0
    public var dnsMessages = 0
    public var completed = 0
    public var errors = 0
    public var unanswered = 0
    public var unmatched = 0
    public var duration: Duration = .zero

    mutating func count(_ event: TransactionEvent) {
        switch event.status {
        case .ok:
            completed += 1
        case .error:
            completed += 1
            errors += 1
        case .unanswered:
            unanswered += 1
        case .unmatched:
            unmatched += 1
        }
    }

    public var summaryText: String {
        String(
            format: "%d packets, %d DNS messages: %d transactions "
                + "(%d errors), %d unanswered, %d unmatched in %.2f s",
            totalPackets, dnsMessages, completed, errors,
            unanswered, unmatched, duration.secondsDouble
        )
    }
}

/// The Phase 3 capture loop, same shape as `Sniffer`/`FlowCollector`.
public struct DNSTransactionCollector {
    private let trackerConfiguration: DNSTransactionTracker.Configuration
    private let registry: DecoderRegistry

    public init(
        trackerConfiguration: DNSTransactionTracker.Configuration = .init(),
        registry: DecoderRegistry = .standard
    ) {
        self.trackerConfiguration = trackerConfiguration
        self.registry = registry
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        emit: (TransactionEvent) -> Void
    ) async throws -> DNSSummary where Source.Element == CapturedPacket {
        let clock = ContinuousClock()
        let origin = clock.now
        var tracker = DNSTransactionTracker(configuration: trackerConfiguration)
        var summary = DNSSummary()

        do {
            for try await captured in source {
                summary.totalPackets += 1
                if let sample = DNSSample(captured: captured, registry: registry) {
                    summary.dnsMessages += 1
                    for event in tracker.observe(sample, at: clock.now - origin) {
                        summary.count(event)
                        emit(event)
                    }
                }
                if Task.isCancelled {
                    break
                }
            }
        } catch is CancellationError {
            // Graceful shutdown (Ctrl-C): fall through to the flush.
        }

        for event in tracker.flush(at: clock.now - origin) {
            summary.count(event)
            emit(event)
        }
        summary.duration = clock.now - origin
        return summary
    }
}
