/// The Phase 2 flow table.
///
/// A pure value type: callers feed it `FlowSample`s tagged with a
/// monotonic offset from the start of the capture, and it returns any
/// flow records that became due — periodic snapshots of active flows,
/// and final records for flows that passed the inactivity timeout.
/// Because time is injected rather than read from a clock, every
/// behavior is deterministically testable.
///
/// Known Phase 2 limitation: expiry and periodic reporting are
/// evaluated when packets arrive, so on a silent interface nothing is
/// emitted until the next packet shows up. A timer-driven tick can be
/// added later without changing this type's API (call sites would
/// invoke a `tick(at:)` on a schedule).
public struct FlowTracker {
    public struct Configuration: Sendable {
        /// How often active flows are re-reported (cumulative counts).
        public var reportInterval: Duration
        /// A flow with no packets for this long is closed and emitted.
        public var timeout: Duration

        public init(
            reportInterval: Duration = .seconds(10),
            timeout: Duration = .seconds(30)
        ) {
            self.reportInterval = reportInterval
            self.timeout = timeout
        }
    }

    private struct Entry {
        let initiator: Endpoint
        var packetsOut = 0
        var bytesOut = 0
        var packetsIn = 0
        var bytesIn = 0
        let firstSeen: Duration
        var lastSeen: Duration
    }

    private let configuration: Configuration
    private var flows: [FlowKey: Entry] = [:]
    private var lastPeriodicReport: Duration = .zero

    /// Total distinct flows created over the tracker's lifetime.
    public private(set) var flowsCreated = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Number of currently active (unexpired) flows.
    public var activeFlowCount: Int {
        flows.count
    }

    /// Accounts for one packet. Returns records that became due:
    /// closed records for flows that timed out, then (if the report
    /// interval elapsed) active snapshots of every live flow.
    public mutating func observe(
        _ sample: FlowSample,
        at now: Duration
    ) -> [FlowRecord] {
        var emitted = expireFlows(at: now)

        var entry = flows[sample.key] ?? {
            flowsCreated += 1
            return Entry(
                initiator: sample.sourceEndpoint,
                firstSeen: now,
                lastSeen: now
            )
        }()
        if sample.sourceEndpoint == entry.initiator {
            entry.packetsOut += 1
            entry.bytesOut += sample.bytes
        } else {
            entry.packetsIn += 1
            entry.bytesIn += sample.bytes
        }
        entry.lastSeen = now
        flows[sample.key] = entry

        if now - lastPeriodicReport >= configuration.reportInterval {
            emitted += sortedRecords(status: .active)
            lastPeriodicReport = now
        }
        return emitted
    }

    /// Closes and returns every remaining flow (end of capture).
    public mutating func flush(at now: Duration) -> [FlowRecord] {
        let records = sortedRecords(status: .closed)
        flows.removeAll()
        return records
    }

    private mutating func expireFlows(at now: Duration) -> [FlowRecord] {
        let expiredKeys = flows.filter {
            now - $0.value.lastSeen > configuration.timeout
        }.keys

        var records: [FlowRecord] = []
        for key in expiredKeys {
            if let entry = flows.removeValue(forKey: key) {
                records.append(record(for: key, entry: entry, status: .closed))
            }
        }
        return records.sorted { $0.firstSeenSeconds < $1.firstSeenSeconds }
    }

    /// Records for all live flows in stable (firstSeen, endpoint) order.
    private func sortedRecords(status: FlowRecord.Status) -> [FlowRecord] {
        flows
            .map { record(for: $0.key, entry: $0.value, status: status) }
            .sorted {
                ($0.firstSeenSeconds, $0.source.description)
                    < ($1.firstSeenSeconds, $1.source.description)
            }
    }

    private func record(
        for key: FlowKey,
        entry: Entry,
        status: FlowRecord.Status
    ) -> FlowRecord {
        let responder = entry.initiator == key.a ? key.b : key.a
        return FlowRecord(
            transport: key.transport,
            source: entry.initiator,
            destination: responder,
            packetsOut: entry.packetsOut,
            bytesOut: entry.bytesOut,
            packetsIn: entry.packetsIn,
            bytesIn: entry.bytesIn,
            firstSeenSeconds: entry.firstSeen.secondsDouble,
            lastSeenSeconds: entry.lastSeen.secondsDouble,
            status: status
        )
    }
}
