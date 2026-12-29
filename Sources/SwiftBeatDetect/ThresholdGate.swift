import Foundation

/// Enforces per-rule `threshold` / `detection_filter` rate limits over a
/// sliding count/time window, keyed by signature and tracked entity
/// (source IP, dest IP, the rule itself, or the flow).
///
/// A value type with `mutating` state: the caller (the alert sink) owns
/// one and consults it per candidate alert. Timestamps are injected, so
/// behavior is fully deterministic and testable.
public struct ThresholdGate: Sendable {
    private struct Counter {
        var windowStart: Double
        var windowSeconds: Int
        var matches: Int
        var emitted: Int
    }

    private struct Key: Hashable {
        let sid: Int
        let track: String
    }

    private var counters: [Key: Counter] = [:]
    private var pruneThreshold = 4096

    public init() {}

    /// Number of active rate-limit windows currently tracked.
    public var activeWindowCount: Int { counters.count }

    /// Whether an alert for `sid` should be emitted now, per `spec`.
    public mutating func permit(
        sid: Int, spec: ThresholdSpec, key trackValue: String, at now: Double
    ) -> Bool {
        if counters.count >= pruneThreshold {
            pruneExpired(at: now)
            pruneThreshold = max(4096, counters.count * 2)
        }

        let key = Key(sid: sid, track: trackValue)
        var counter = counters[key] ?? Counter(
            windowStart: now, windowSeconds: spec.seconds, matches: 0, emitted: 0
        )

        // A positive `seconds` gives a sliding window; 0 means count-only.
        if spec.seconds > 0, now - counter.windowStart >= Double(spec.seconds) {
            counter = Counter(windowStart: now, windowSeconds: spec.seconds, matches: 0, emitted: 0)
        }
        counter.windowSeconds = spec.seconds
        counter.matches += 1

        var allow = false
        switch spec.kind {
        case .limit:
            allow = counter.emitted < spec.count
        case .threshold:
            if counter.matches >= spec.count {
                allow = true
                counter = Counter(windowStart: now, windowSeconds: spec.seconds, matches: 0, emitted: 0)  // reset after firing
            }
        case .both:
            allow = counter.matches >= spec.count && counter.emitted == 0
        case .detectionFilter:
            allow = counter.matches >= spec.count
        }

        if allow && spec.kind != .threshold { counter.emitted += 1 }
        counters[key] = counter
        return allow
    }

    /// Removes counters whose time window has elapsed as of `now`,
    /// bounding memory growth on long-running captures.
    public mutating func pruneExpired(at now: Double) {
        counters = counters.filter { _, counter in
            counter.windowSeconds <= 0 || now - counter.windowStart < Double(counter.windowSeconds)
        }
    }

    /// The tracking key for a spec given an alert's endpoints.
    public static func trackValue(
        _ track: ThresholdSpec.Track, source: String, destination: String
    ) -> String {
        switch track {
        case .bySrc: source
        case .byDst: destination
        case .byRule: ""
        case .byFlow: "\(source)->\(destination)"
        }
    }
}
