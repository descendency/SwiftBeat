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

    private mutating func evictIfNeeded(_ name: String) {
        guard maxTableEntries > 0, var keys = order[name], keys.count > maxTableEntries
        else { return }
        while keys.count > maxTableEntries, let oldest = keys.popFirst() {
            tables[name]?.removeValue(forKey: oldest)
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
                destinationAddress: event.string("id.resp_h")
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
                destinationAddress: event.string("id.resp_h")
            ))]
        }
    }
}
