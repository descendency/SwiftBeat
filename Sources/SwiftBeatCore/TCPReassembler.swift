import Foundation

/// The Phase 4 TCP reassembly engine.
///
/// Tracks connections by normalized 5-tuple, identifies the client
/// (SYN sender), reassembles both directions into ordered byte streams,
/// and emits lifecycle + data events. Like the earlier trackers it's a
/// pure value type, but its time source is the packet timestamp passed
/// to `observe`, so idle-timeout behavior is correct when replaying a
/// `.pcap` recorded earlier — and still fully deterministic in tests.
public struct TCPReassembler {
    public struct Configuration: Sendable {
        /// Close a connection with no packets for this long.
        public var idleTimeout: Duration
        /// Per-direction cap on out-of-order bytes before the earliest
        /// gap is abandoned (bounds memory against capture loss).
        public var maxBufferedBytesPerStream: Int

        public init(
            idleTimeout: Duration = .seconds(60),
            maxBufferedBytesPerStream: Int = 1 << 20
        ) {
            self.idleTimeout = idleTimeout
            self.maxBufferedBytesPerStream = maxBufferedBytesPerStream
        }
    }

    private struct Connection {
        let id: TCPConnectionID
        var clientStream = TCPStream()
        var serverStream = TCPStream()
        var lastActivity: Date
    }

    private let config: Configuration
    private var connections: [FlowKey: Connection] = [:]

    /// Total connections seen over the reassembler's lifetime.
    public private(set) var connectionsOpened = 0

    public init(configuration: Configuration = Configuration()) {
        self.config = configuration
    }

    /// Connections currently open.
    public var activeConnectionCount: Int {
        connections.count
    }

    public mutating func observe(
        _ segment: TCPSegment,
        at now: Date
    ) -> [TCPStreamEvent] {
        var events = expire(at: now)
        let key = segment.key

        var isNew = false
        if connections[key] == nil {
            let (client, server) = endpoints(for: segment)
            connections[key] = Connection(
                id: TCPConnectionID(client: client, server: server),
                lastActivity: now
            )
            isNew = true
            connectionsOpened += 1
        }
        guard var conn = connections[key] else { return events }
        if isNew {
            events.append(.opened(conn.id))
        }
        conn.lastActivity = now

        if segment.rst {
            events.append(.closed(conn.id, .reset))
            connections.removeValue(forKey: key)
            return events
        }

        let direction: TCPDirection =
            segment.source == conn.id.client ? .clientToServer : .serverToClient

        let outputs: [StreamOutput]
        if direction == .clientToServer {
            outputs = conn.clientStream.process(
                seq: segment.sequence,
                syn: segment.syn,
                fin: segment.fin,
                payload: segment.payload,
                maxBuffer: config.maxBufferedBytesPerStream
            )
        } else {
            outputs = conn.serverStream.process(
                seq: segment.sequence,
                syn: segment.syn,
                fin: segment.fin,
                payload: segment.payload,
                maxBuffer: config.maxBufferedBytesPerStream
            )
        }

        for output in outputs {
            switch output {
            case .data(let data):
                events.append(.data(conn.id, direction, data))
            case .gap(let length):
                events.append(.gap(conn.id, direction, length))
            case .finished:
                break  // completion handled below once both sides end
            }
        }

        if conn.clientStream.finished && conn.serverStream.finished {
            events.append(.closed(conn.id, .finished))
            connections.removeValue(forKey: key)
        } else {
            connections[key] = conn
        }
        return events
    }

    /// Closes every remaining connection (end of capture).
    public mutating func flush(at now: Date) -> [TCPStreamEvent] {
        let events = connections.values.map {
            TCPStreamEvent.closed($0.id, .captureEnded)
        }
        connections.removeAll()
        return events
    }

    private mutating func expire(at now: Date) -> [TCPStreamEvent] {
        let timeout = config.idleTimeout.secondsDouble
        let dead = connections.filter {
            now.timeIntervalSince($0.value.lastActivity) > timeout
        }
        for key in dead.keys {
            connections.removeValue(forKey: key)
        }
        return dead.values.map { .closed($0.id, .timedOut) }
    }

    /// Assigns client/server from the handshake: the SYN (without ACK)
    /// sender is the client; a SYN-ACK means the sender is the server.
    /// With no SYN (mid-stream capture) the first side seen is assumed
    /// to be the client.
    private func endpoints(for segment: TCPSegment) -> (client: Endpoint, server: Endpoint) {
        if segment.syn && segment.ack {
            return (segment.destination, segment.source)
        }
        return (segment.source, segment.destination)
    }
}
