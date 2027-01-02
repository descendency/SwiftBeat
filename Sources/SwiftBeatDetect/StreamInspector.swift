import Foundation
import SwiftBeatCore
import SwiftFlowCore

/// Finds rule content that is split across TCP segments.
///
/// `DetectionEngine.inspect(_:flowbits:)` sees one packet at a time, so an
/// attacker can hide a pattern by cutting it in two. This inspector matches the
/// same rules against each new piece of a reassembled stream together with the
/// bytes before it. It reports only what no single piece contains, because the
/// packet path has already reported the rest.
///
/// Rules about one packet (`dsize`, `ttl`, `flags`) stay on the packet path, and
/// so do rules without required content. `offset` and `depth` count from the
/// start of the stream, so such rules apply only while the start is in view.
/// A retransmission that repeats old bytes and adds new ones can report a match
/// on both paths.
///
/// A reference type owned by the capture task and touched only from its serial
/// callbacks, like `FlowbitStore`.
public final class StreamInspector: @unchecked Sendable {
    /// Earlier bytes kept for each direction. A match can span this many bytes
    /// plus the newest piece.
    public static let retainedBytes = 2048

    private struct Side {
        var tail: [UInt8] = []
        /// Position of `tail` in the stream.
        var start = 0
        /// For each rule that matched, the position after the matching piece.
        var matched: [Int: Int] = [:]
        /// For each rule, the position after the last sighting of its fast
        /// pattern. The rest of its content can arrive later.
        var sighted: [Int: Int] = [:]
        /// Continues the pattern scan, so no byte is scanned twice.
        var scan = MultiPatternMatcher.start
    }

    private struct Connection {
        var client = Side()
        var server = Side()
    }

    private let engine: DetectionEngine
    private var connections: [TCPConnectionID: Connection] = [:]

    private let patterns: MultiPatternMatcher

    init(engine: DetectionEngine) {
        self.engine = engine
        patterns = engine.streamIndex.payloadMatcher ?? MultiPatternMatcher(patterns: [])
    }

    /// Connections that are open now.
    public var connectionCount: Int { connections.count }

    public func inspect(
        _ event: TCPStreamEvent, at time: Date, flowbits: FlowbitStore? = nil
    ) -> [Alert] {
        switch event {
        case .opened(let id):
            connections[id] = nil
            return []
        case .closed(let id, _):
            connections[id] = nil
            return []
        case .gap(let id, let direction, let length):
            update(id, direction) { side in
                // Bytes on both sides of a gap do not touch.
                side.start += side.tail.count + length
                side.tail = []
                side.sighted = [:]
                side.scan = MultiPatternMatcher.start
            }
            return []
        case .data(let id, let direction, let data):
            guard !data.isEmpty else { return [] }
            return update(id, direction) { side in
                let alerts = match(
                    [UInt8](data), side: &side, id: id, direction: direction, at: time, flowbits)
                side.tail += data
                let excess = side.tail.count - Self.retainedBytes
                if excess > 0 {
                    side.tail.removeFirst(excess)
                    side.start += excess
                }
                return alerts
            }
        }
    }

    private func update<T>(
        _ id: TCPConnectionID, _ direction: StreamDirection, _ body: (inout Side) -> T
    ) -> T {
        // In place: copying a side out would copy its bytes.
        direction == .clientToServer
            ? body(&connections[id, default: Connection()].client)
            : body(&connections[id, default: Connection()].server)
    }

    private func match(
        _ piece: [UInt8], side: inout Side, id: TCPConnectionID, direction: StreamDirection,
        at time: Date, _ flowbits: FlowbitStore?
    ) -> [Alert] {
        let pieceStart = side.start + side.tail.count
        patterns.scan(piece, from: &side.scan) { rules, count in
            for rule in rules { side.sighted[rule] = pieceStart + count }
        }
        guard !side.sighted.isEmpty else { return [] }
        let start = side.start
        side.sighted = side.sighted.filter { $0.value > start }
        let candidates = side.sighted.keys.sorted()
        guard !candidates.isEmpty else { return [] }
        let window = side.tail + piece
        let end = side.start + window.count

        let (source, destination) =
            direction == .clientToServer ? (id.client, id.server) : (id.server, id.client)
        let packet = PacketInspection(
            streamFrom: source, to: destination, payload: piece, at: time)
        guard !engine.isPassed(packet, flowbits) else { return [] }
        var alerts: [Alert] = []
        for rule in candidates {
            // The packet path reports a match inside one piece. It counts
            // `offset` and `depth` from the start of each packet.
            if engine.streamRule(rule, matches: piece, startsStream: true) {
                side.matched[rule] = end
                side.sighted[rule] = nil
                continue
            }
            // Bytes of an earlier match cannot take part in a new one.
            let from = max(side.start, side.matched[rule] ?? 0)
            let bytes = from == side.start ? window : Array(window[(from - side.start)...])
            guard bytes.count > piece.count,
                engine.streamRule(rule, matches: bytes, startsStream: from == 0)
            else { continue }
            // Also when flowbits refuse it: a bit set later must not revive it.
            side.matched[rule] = end
            side.sighted[rule] = nil
            switch engine.streamAlert(rule, packet, flowbits: flowbits) {
            case .report(let alert): alerts.append(alert)
            case .passed: return []
            case .silent, nil: break
            }
        }
        return alerts
    }
}

extension PacketInspection {
    fileprivate init(
        streamFrom source: FlowEndpoint, to destination: FlowEndpoint, payload: [UInt8], at time: Date
    ) {
        let sourceAddress = source.address.description
        let destinationAddress = destination.address.description
        let isIPv6 = source.address.isIPv6
        self.init(
            sourceAddress: sourceAddress, destinationAddress: destinationAddress,
            sourceIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(sourceAddress),
            destinationIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(destinationAddress),
            isIPv6: isIPv6, transport: .tcp, sourcePort: source.port,
            destinationPort: destination.port, payload: Data(payload), timestamp: time)
    }
}
