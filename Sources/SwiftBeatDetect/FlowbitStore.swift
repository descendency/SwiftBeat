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

    /// Releases all flowbits and flowints held for a finished flow,
    /// preventing unbounded memory growth and stale state on 5-tuple reuse.
    public func remove(_ key: FlowKey) {
        bits.removeValue(forKey: key)
        ints.removeValue(forKey: key)
        trackedKeys.remove(key)
    }

    /// Flows currently holding at least one bit or counter.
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
        if bits[key] == nil && ints[key] == nil {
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
