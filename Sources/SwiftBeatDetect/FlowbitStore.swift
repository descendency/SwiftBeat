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

    public init() {}

    // MARK: flowbits

    public func isSet(_ key: FlowKey, _ name: String) -> Bool {
        bits[key]?.contains(name) ?? false
    }

    public func set(_ key: FlowKey, _ name: String) {
        bits[key, default: []].insert(name)
    }

    public func unset(_ key: FlowKey, _ name: String) {
        bits[key]?.remove(name)
    }

    public func toggle(_ key: FlowKey, _ name: String) {
        if bits[key, default: []].contains(name) {
            bits[key]?.remove(name)
        } else {
            bits[key, default: []].insert(name)
        }
    }

    // MARK: flowint

    /// The counter's value, or nil if never set on this flow.
    public func flowint(_ key: FlowKey, _ name: String) -> Int? {
        ints[key]?[name]
    }

    public func setFlowint(_ key: FlowKey, _ name: String, _ value: Int) {
        ints[key, default: [:]][name] = value
    }

    /// Flows currently holding at least one bit or counter.
    public var trackedFlowCount: Int {
        Set(bits.keys).union(ints.keys).count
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
}
