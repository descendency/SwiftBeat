import Foundation

/// State carried across events — the policy layer's memory, and the
/// place an embedded language's global tables would live. Handlers get
/// it `inout` and may read or mutate it.
public struct PolicyState: Sendable {
    public var values: [String: PolicyValue] = [:]
    public var tables: [String: [String: PolicyValue]] = [:]

    /// Amortized O(1) FIFO queue of keys for bounded eviction.
    private struct KeyQueue: Sendable {
        private var elements: [String] = []
        private var head = 0

        var count: Int { elements.count - head }

        mutating func append(_ key: String) {
            elements.append(key)
        }

        mutating func popFirst() -> String? {
            guard head < elements.count else { return nil }
            let first = elements[head]
            head += 1
            if head == elements.count {
                elements.removeAll(keepingCapacity: true)
                head = 0
            } else if head >= 64 && head * 2 >= elements.count {
                elements.removeFirst(head)
                head = 0
            }
            return first
        }
    }

    /// Per-table insertion order (oldest first), for bounded eviction.
    private var order: [String: KeyQueue] = [:]
    /// Max entries per table before the oldest are evicted. Live captures
    /// key tables by address and would otherwise grow without bound; a
    /// finite pcap read leaves this 0 (unbounded). Set via the engine.
    public var maxTableEntries: Int = 0

    public init() {}

    public mutating func increment(_ key: String, by amount: Int = 1) {
        let current = values[key]?.intValue ?? 0
        values[key] = .count(current + amount)
    }

    /// Sets a table cell, tracking insertion order and evicting the
    /// oldest entries once the table exceeds `maxTableEntries`.
    public mutating func setTable(_ name: String, key: String, value: PolicyValue) {
        if tables[name]?[key] == nil {
            order[name, default: KeyQueue()].append(key)
        }
        tables[name, default: [:]][key] = value
        evictIfNeeded(name)
    }

    public mutating func incrementTable(_ name: String, key: String, by amount: Int = 1) {
        let current = tables[name]?[key]?.intValue ?? 0
        setTable(name, key: key, value: .count(current + amount))
    }

    // MARK: windows

    /// A cell looks back at no more than this many events. An older event
    /// leaves the cell early, so a higher count is not possible.
    static let maxWindowEvents = 10_000

    /// The recent events of one cell, oldest first.
    private struct Window: Sendable {
        private struct Entry { let ts: Double; let value: String?; let amount: Int }
        private var entries: [Entry] = []
        private var head = 0
        private var latest = -Double.infinity
        private var total = 0
        private var distinct: [String: Int] = [:]

        mutating func observe(at ts: Double, value: String?, amount: Int, within seconds: Int?) -> Int {
            latest = max(latest, ts)
            let start = seconds.map { latest - Double($0) } ?? -.infinity
            if ts > start {
                // Connections are reported when they end, so a start time can
                // be earlier than the one before.
                var place = entries.count
                while place > head, entries[place - 1].ts > ts { place -= 1 }
                entries.insert(Entry(ts: ts, value: value, amount: amount), at: place)
                total = total.addingReportingOverflow(amount).overflow ? .max : total + amount
                if let value { distinct[value, default: 0] += 1 }
            }
            while head < entries.count,
                entries[head].ts <= start || entries.count - head > PolicyState.maxWindowEvents
            {
                let old = entries[head]
                head += 1
                total -= old.amount
                if let value = old.value, let count = distinct[value] {
                    distinct[value] = count == 1 ? nil : count - 1
                }
            }
            if head >= 64, head * 2 >= entries.count {
                entries.removeFirst(head)
                head = 0
            }
            return value == nil ? total : distinct.count
        }
    }

    private var windows: [String: [String: Window]] = [:]

    /// Notes an event and sets the cell to what its window then holds: the
    /// number of different values if there is a `value`, else the total of the
    /// amounts, which is the number of events when each amount is 1.
    public mutating func observe(
        _ name: String, key: String, at ts: Double, value: String? = nil, amount: Int = 1,
        within seconds: Int?
    ) {
        let result = windows[name, default: [:]][key, default: Window()]
            .observe(at: ts, value: value, amount: amount, within: seconds)
        setTable(name, key: key, value: .count(result))
    }

    /// How steadily the events of one cell come.
    private struct Pace: Sendable {
        var last: Double
        var wait = 0.0
        var run = 0
    }

    private var paces: [String: [String: Pace]] = [:]
    /// How far a wait may be from the average of its run, as a part of it.
    static let paceTolerance = 0.25

    /// Notes an event and sets the cell to the number of waits in a row that
    /// were about equally long. An event `over` seconds or less after the last
    /// one belongs to the same burst and is ignored.
    public mutating func pace(_ name: String, key: String, at ts: Double, over seconds: Double) {
        guard var pace = paces[name]?[key] else {
            paces[name, default: [:]][key] = Pace(last: ts)
            return setTable(name, key: key, value: .count(0))
        }
        let wait = ts - pace.last
        guard wait > seconds else { return }
        if pace.run > 0, abs(wait - pace.wait) <= pace.wait * Self.paceTolerance {
            pace.wait += (wait - pace.wait) / Double(pace.run + 1)
            pace.run += 1
        } else {
            pace.wait = wait
            pace.run = 1
        }
        pace.last = ts
        paces[name]?[key] = pace
        setTable(name, key: key, value: .count(pace.run))
    }

    private mutating func evictIfNeeded(_ name: String) {
        guard maxTableEntries > 0, var keys = order[name], keys.count > maxTableEntries
        else { return }
        while keys.count > maxTableEntries, let oldest = keys.popFirst() {
            tables[name]?.removeValue(forKey: oldest)
            windows[name]?.removeValue(forKey: oldest)
            paces[name]?.removeValue(forKey: oldest)
        }
        order[name] = keys
    }
}

/// The unit of policy: given an event and mutable state, return effects.
/// Swift closures satisfy this today; interpreted script would produce
/// the same type tomorrow — that interchangeability is the whole point.
public typealias PolicyHandler = @Sendable (PolicyEvent, inout PolicyState) -> [Action]

/// Runs policies against the semantic event stream. Register handlers by
/// event name, feed it bus events, and it dispatches, threads state, and
/// applies the actions handlers return (notices to `onNotice`, generic
/// logs to `onLog`). `@unchecked Sendable` because it is created inside
/// the capture task and touched only from its serial handler.
public final class PolicyEngine: @unchecked Sendable {
    private var handlers: [String: [PolicyHandler]] = [:]
    private var state = PolicyState()
    private let onNotice: @Sendable (Notice) -> Void
    private let onLog: @Sendable (String, [String: PolicyValue]) -> Void

    public private(set) var noticeCount = 0

    public init(
        onNotice: @escaping @Sendable (Notice) -> Void,
        onLog: @escaping @Sendable (String, [String: PolicyValue]) -> Void = { _, _ in },
        maxTableEntries: Int = 0
    ) {
        self.onNotice = onNotice
        self.onLog = onLog
        self.state.maxTableEntries = maxTableEntries
    }

    /// Registers a handler for a named event (data-driven: a script
    /// loader would call this same method).
    public func on(_ eventName: String, _ handler: @escaping PolicyHandler) {
        handlers[eventName, default: []].append(handler)
    }

    public var registeredEventNames: Set<String> { Set(handlers.keys) }

    /// Bus entry point: normalize and dispatch.
    public func handle(_ event: NetworkEvent) {
        for policyEvent in PolicyEvent.from(event) {
            dispatch(policyEvent)
        }
    }

    /// Dispatch a semantic event directly (also the unit test seam).
    public func dispatch(_ event: PolicyEvent) {
        guard let matched = handlers[event.name] else { return }
        for handler in matched {
            for action in handler(event, &state) {
                apply(action)
            }
        }
    }

    public var currentState: PolicyState { state }

    private func apply(_ action: Action) {
        switch action {
        case .notice(let notice):
            noticeCount += 1
            onNotice(notice)
        case .log(let stream, let fields):
            onLog(stream, fields)
        }
    }
}

/// A starter set of built-in policies, written in Swift — proof the API
/// works, and a template for what the language will express. These flag
/// benign-but-notable conditions rather than making detection claims.
public enum StandardPolicies {
    public static func install(into engine: PolicyEngine) {
        // An HTTP request with no User-Agent header.
        engine.on("http_request") { event, _ in
            guard !event.isSet("user_agent") else { return [] }
            return [.notice(Notice(
                ts: event.ts,
                note: "HTTP::Missing_User_Agent",
                message: "\(event.string("method") ?? "?") \(event.string("uri") ?? "/") sent without a User-Agent",
                uid: event.uid,
                sourceAddress: event.string("id.orig_h"),
                destinationAddress: event.string("id.resp_h"),
                connection: event.connection
            ))]
        }

        // A TLS handshake with no SNI — unusual for normal browsing.
        engine.on("ssl_established") { event, _ in
            guard !event.isSet("server_name") else { return [] }
            return [.notice(Notice(
                ts: event.ts,
                note: "SSL::No_SNI",
                message: "TLS handshake to \(event.string("id.resp_h") ?? "?") offered no SNI",
                uid: event.uid,
                sourceAddress: event.string("id.orig_h"),
                destinationAddress: event.string("id.resp_h"),
                connection: event.connection
            ))]
        }
    }
}
