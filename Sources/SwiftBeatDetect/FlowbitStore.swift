import Foundation
import SwiftBeatCore

/// Per-flow named rule state — the named bits (`flowbits`) and integer
/// counters (`flowint`) that let one rule's match gate or inform
/// another's on the same connection (e.g. set `logged_in` on a login
/// response, then alert only on later requests where it `isset`).
///
/// Keyed by the canonical (bidirectional) `FlowKey`, so state set on a
/// client→server packet is visible on the server→client reply.
///
/// A reference type owned by the capture task and touched only from its
/// serial callbacks — `@unchecked Sendable` for the same reason as the
/// alert/conn writers.
public final class FlowbitStore: @unchecked Sendable {
    private var bits: [FlowKey: Set<String>] = [:]
    private var ints: [FlowKey: [String: Int]] = [:]
    private var states: [FlowKey: State] = [:]
    private var insertionOrder: [FlowKey] = []
    private var orderHead = 0
    private var trackedKeys: Set<FlowKey> = []

    /// Maximum distinct flows tracked before oldest flows are evicted
    /// (0 = unbounded). Set on live captures to bound memory even when
    /// flows close without a teardown signal.
    public let maxFlows: Int

    public init(maxFlows: Int = 0) {
        self.maxFlows = maxFlows
    }

    // MARK: flowbits

    public func isSet(_ key: FlowKey, _ name: String) -> Bool {
        bits[key]?.contains(name) ?? false
    }

    public func set(_ key: FlowKey, _ name: String) {
        track(key)
        bits[key, default: []].insert(name)
    }

    public func unset(_ key: FlowKey, _ name: String) {
        bits[key]?.remove(name)
        if bits[key]?.isEmpty == true {
            bits.removeValue(forKey: key)
            pruneIfEmpty(key)
        }
    }

    public func toggle(_ key: FlowKey, _ name: String) {
        if bits[key]?.contains(name) == true {
            unset(key, name)
        } else {
            set(key, name)
        }
    }

    // MARK: flowint

    /// The counter's value, or nil if never set on this flow.
    public func flowint(_ key: FlowKey, _ name: String) -> Int? {
        ints[key]?[name]
    }

    public func setFlowint(_ key: FlowKey, _ name: String, _ value: Int) {
        track(key)
        ints[key, default: [:]][name] = value
    }

    // MARK: pass rules and protocols

    /// What the engine remembers of a flow apart from named state.
    struct State {
        /// A `pass` rule covers the rest of the flow.
        var isPassed = false
        /// The senders whose latest packet with content a `pass` rule matched.
        /// A transaction or a piece of a stream comes from that packet.
        var passedSenders: Set<Endpoint> = []
        /// The application protocols seen so far.
        var protocols: [RuleProtocol] = []
        /// Matches of rules for an application protocol, until it is known.
        var held: [HeldMatch] = []
        /// Rules that alert only once for a flow.
        var reported: Set<Int> = []
    }

    struct HeldMatch {
        let rule: Rule
        let alert: Alert
    }

    /// Matches kept for a flow whose protocol is not known.
    private static let maxHeld = 32

    func state(_ key: FlowKey) -> State? { states[key] }

    func passFlow(_ key: FlowKey) {
        track(key)
        states[key, default: State()].isPassed = true
        states[key]?.held = []
    }

    func notePacket(from sender: Endpoint, passed: Bool, in key: FlowKey) {
        if passed {
            track(key)
            states[key, default: State()].passedSenders.insert(sender)
        } else if states[key]?.passedSenders.contains(sender) == true {
            states[key]?.passedSenders.remove(sender)
        }
    }

    func hold(_ match: HeldMatch, in key: FlowKey) {
        track(key)
        guard states[key, default: State()].held.count < Self.maxHeld else { return }
        states[key, default: State()].held.append(match)
    }

    /// Notes the protocol of a flow, and returns the matches that waited for it.
    func identify(_ key: FlowKey, as proto: RuleProtocol) -> [HeldMatch] {
        guard states[key]?.protocols.contains(proto) != true else { return [] }
        track(key)
        states[key, default: State()].protocols.append(proto)
        let held = states[key]?.held ?? []
        guard !held.isEmpty else { return [] }
        states[key]?.held = held.filter { $0.rule.header.proto != proto }
        return held.filter { $0.rule.header.proto == proto }
    }

    /// Returns whether this is the first report of `rule` in the flow.
    func reportOnce(_ rule: Int, in key: FlowKey) -> Bool {
        track(key)
        return states[key, default: State()].reported.insert(rule).inserted
    }

    /// Releases all flowbits and flowints held for a finished flow,
    /// preventing unbounded memory growth and stale state on 5-tuple reuse.
    public func remove(_ key: FlowKey) {
        bits.removeValue(forKey: key)
        ints.removeValue(forKey: key)
        states.removeValue(forKey: key)
        trackedKeys.remove(key)
    }

    /// Flows currently holding a bit, a counter or other state.
    public var trackedFlowCount: Int {
        trackedKeys.count
    }

    private func track(_ key: FlowKey) {
        if trackedKeys.insert(key).inserted {
            insertionOrder.append(key)
            evictIfNeeded()
        }
    }

    private func pruneIfEmpty(_ key: FlowKey) {
        if bits[key] == nil && ints[key] == nil && states[key] == nil {
            trackedKeys.remove(key)
        }
    }

    private func evictIfNeeded() {
        guard maxFlows > 0, trackedKeys.count > maxFlows else { return }
        while trackedKeys.count > maxFlows, orderHead < insertionOrder.count {
            let oldest = insertionOrder[orderHead]
            orderHead += 1
            if trackedKeys.remove(oldest) != nil {
                bits.removeValue(forKey: oldest)
                ints.removeValue(forKey: oldest)
                states.removeValue(forKey: oldest)
            }
        }
        if orderHead == insertionOrder.count {
            insertionOrder.removeAll(keepingCapacity: true)
            orderHead = 0
        } else if orderHead >= 64 && orderHead * 2 >= insertionOrder.count {
            insertionOrder.removeFirst(orderHead)
            orderHead = 0
        }
    }
}

extension FlowKey {
    /// The flow a packet belongs to, folding both directions into one key.
    init(packet: PacketInspection) {
        self.init(
            transport: packet.transport.name,
            between: Endpoint(address: packet.sourceAddress, port: packet.sourcePort ?? 0),
            and: Endpoint(address: packet.destinationAddress, port: packet.destinationPort ?? 0)
        )
    }

    /// The flow an app-layer transaction belongs to.
    init(transaction tx: InspectableTransaction) {
        self.init(
            transport: tx.transport,
            between: Endpoint(address: tx.clientAddress, port: tx.clientPort ?? 0),
            and: Endpoint(address: tx.serverAddress, port: tx.serverPort ?? 0)
        )
    }

    /// The flow a closed `conn.log` record belongs to, so `FlowbitStore`
    /// can evict finished flows on `.connection` events.
    public init(connection record: ConnectionRecord) {
        self.init(
            transport: record.proto,
            between: Endpoint(address: record.originatorAddress, port: record.originatorPort),
            and: Endpoint(address: record.responderAddress, port: record.responderPort)
        )
    }
}
