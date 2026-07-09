import Foundation

/// The connection-relevant facts from one captured packet. Constructed
/// from the wire by `connectionPacket(from:registry:)`, or directly in
/// tests. `payloadBytes` is the L4 payload length (accurate for TCP);
/// `ipBytes` is the on-wire frame length.
public struct ConnectionPacket: Sendable {
    public let key: FlowKey
    public let source: Endpoint
    public let destination: Endpoint
    public let transport: String
    public let ipBytes: Int
    public let payloadBytes: Int
    public let syn: Bool
    public let ack: Bool
    public let fin: Bool
    public let rst: Bool
    public let timestamp: Date
    /// ICMP message type/code (nil otherwise). Reported Zeek-style in
    /// the connection record: type as `id.orig_p`, code as `id.resp_p`.
    public let icmpType: UInt8?
    public let icmpCode: UInt8?

    public init(
        key: FlowKey, source: Endpoint, destination: Endpoint,
        transport: String, ipBytes: Int, payloadBytes: Int,
        syn: Bool = false, ack: Bool = false, fin: Bool = false, rst: Bool = false,
        timestamp: Date,
        icmpType: UInt8? = nil, icmpCode: UInt8? = nil
    ) {
        self.key = key
        self.source = source
        self.destination = destination
        self.transport = transport
        self.ipBytes = ipBytes
        self.payloadBytes = payloadBytes
        self.syn = syn
        self.ack = ack
        self.fin = fin
        self.rst = rst
        self.timestamp = timestamp
        self.icmpType = icmpType
        self.icmpCode = icmpCode
    }
}

/// Tracks bidirectional connections and emits Zeek-style
/// `ConnectionRecord`s. A pure value type driven by injected packet
/// timestamps, so every behavior is deterministic and testable.
///
/// A connection is emitted when it terminates (both FINs, or a RST) or
/// when it passes the inactivity timeout; `flush()` emits whatever
/// remains at end of capture. The originator is the side that sent the
/// first packet we saw for the connection (the SYN, typically).
public struct ConnectionTracker {
    public struct Configuration: Sendable {
        /// A connection with no packets for this long is closed and emitted.
        public var inactivityTimeout: Duration
        public init(inactivityTimeout: Duration = .seconds(60)) {
            self.inactivityTimeout = inactivityTimeout
        }
    }

    private struct Entry {
        let uid: String
        let initiator: Endpoint
        let responder: Endpoint
        let transport: String
        var service: String?
        let firstSeen: Date
        var lastSeen: Date

        var origPackets = 0, origBytes = 0, origIPBytes = 0
        var respPackets = 0, respBytes = 0, respIPBytes = 0

        // TCP handshake / teardown state.
        var origSyn = false, respSynAck = false
        var origFin = false, respFin = false
        var origRst = false, respRst = false

        var history = ""
        var historySeen: Set<Character> = []

        // ICMP type/code from the first packet (Zeek reports these in
        // the port columns; the flow key itself carries no ports).
        var icmpType: UInt8?
        var icmpCode: UInt8?
    }

    private let configuration: Configuration
    private var connections: [FlowKey: Entry] = [:]
    private var generator = SystemRandomNumberGenerator()

    /// UIDs kept keyed by connection, retained past terminal close so a
    /// transaction completing on the closing packet can still be stamped.
    /// Cleared at flush; a live-capture prune of long-closed entries is
    /// future work.
    private var uidByKey: [FlowKey: String] = [:]

    /// Total distinct connections created over the tracker's lifetime.
    public private(set) var connectionsCreated = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var activeConnectionCount: Int { connections.count }

    /// The UID assigned to a connection, if seen (including one that has
    /// already closed this session).
    public func uid(for key: FlowKey) -> String? { uidByKey[key] }

    /// Records an analyzer-derived service (e.g. `http`, `ssl`) on an
    /// open connection, so its `conn.log` record reflects the real
    /// protocol rather than the port heuristic. A no-op once closed.
    public mutating func noteService(_ service: String, for key: FlowKey) {
        connections[key]?.service = service
    }

    /// Accounts for one packet. Returns records that became due: any
    /// connections that timed out, plus this connection if the packet
    /// terminated it (both FINs, or a RST).
    public mutating func observe(_ packet: ConnectionPacket) -> [ConnectionRecord] {
        var emitted = expire(before: packet.timestamp)

        var entry: Entry
        if let existing = connections[packet.key] {
            entry = existing
        } else {
            connectionsCreated += 1
            let uid = ConnectionUID.generate(using: &generator)
            uidByKey[packet.key] = uid
            entry = Entry(
                uid: uid,
                initiator: packet.source,
                responder: packet.destination,
                transport: packet.transport,
                service: Self.service(forPort: packet.destination.port),
                firstSeen: packet.timestamp,
                lastSeen: packet.timestamp,
                icmpType: packet.icmpType,
                icmpCode: packet.icmpCode
            )
        }

        let fromOriginator = packet.source == entry.initiator
        if fromOriginator {
            entry.origPackets += 1
            entry.origBytes += packet.payloadBytes
            entry.origIPBytes += packet.ipBytes
        } else {
            entry.respPackets += 1
            entry.respBytes += packet.payloadBytes
            entry.respIPBytes += packet.ipBytes
        }
        entry.lastSeen = packet.timestamp

        if packet.transport == "tcp" {
            updateTCPState(&entry, packet: packet, fromOriginator: fromOriginator)
        }
        appendHistory(&entry, packet: packet, fromOriginator: fromOriginator)
        connections[packet.key] = entry

        if packet.transport == "tcp", isTerminated(entry) {
            connections.removeValue(forKey: packet.key)
            emitted.append(record(for: entry))
        }
        return emitted
    }

    /// Closes and returns every remaining connection (end of capture).
    public mutating func flush() -> [ConnectionRecord] {
        let records = connections.values
            .map(record(for:))
            .sorted { $0.ts < $1.ts }
        connections.removeAll()
        uidByKey.removeAll()
        return records
    }

    // MARK: State transitions

    private func updateTCPState(_ entry: inout Entry, packet: ConnectionPacket, fromOriginator: Bool) {
        if packet.syn && !packet.ack && fromOriginator { entry.origSyn = true }
        if packet.syn && packet.ack && !fromOriginator { entry.respSynAck = true }
        if packet.fin { if fromOriginator { entry.origFin = true } else { entry.respFin = true } }
        if packet.rst { if fromOriginator { entry.origRst = true } else { entry.respRst = true } }
    }

    private func isTerminated(_ entry: Entry) -> Bool {
        (entry.origFin && entry.respFin) || entry.origRst || entry.respRst
    }

    /// Appends a Zeek history letter for the packet, once per
    /// direction+kind: uppercase from the originator, lowercase from the
    /// responder. S=SYN, H=SYN+ACK, A=ACK, D=data, F=FIN, R=RST.
    private func appendHistory(_ entry: inout Entry, packet: ConnectionPacket, fromOriginator: Bool) {
        guard let base = Self.historyLetter(packet) else { return }
        let letter = fromOriginator ? base : Character(base.lowercased())
        if entry.historySeen.insert(letter).inserted {
            entry.history.append(letter)
        }
    }

    private static func historyLetter(_ packet: ConnectionPacket) -> Character? {
        if packet.syn && packet.ack { return "H" }
        if packet.syn { return "S" }
        if packet.rst { return "R" }
        if packet.fin { return "F" }
        if packet.payloadBytes > 0 { return "D" }
        if packet.ack { return "A" }
        return nil
    }

    /// A pragmatic subset of Zeek's `conn_state`.
    private func connectionState(_ entry: Entry) -> String {
        guard entry.transport == "tcp" else {
            return entry.respPackets > 0 ? "SF" : "S0"  // UDP/other: reply or not
        }
        let established = entry.origSyn && entry.respSynAck
        if !entry.origSyn && !entry.respSynAck { return "OTH" }  // midstream
        if entry.origSyn && !entry.respSynAck {
            if entry.respRst { return "REJ" }
            if entry.origFin { return "SH" }
            return "S0"
        }
        if established && entry.origFin && entry.respFin { return "SF" }
        if entry.origRst { return "RSTO" }
        if entry.respRst { return "RSTR" }
        return "S1"  // established, not cleanly closed
    }

    private mutating func expire(before now: Date) -> [ConnectionRecord] {
        let timeout = configuration.inactivityTimeout.secondsDouble
        let expiredKeys = connections.filter {
            now.timeIntervalSince($0.value.lastSeen) > timeout
        }.keys
        var records: [ConnectionRecord] = []
        for key in expiredKeys {
            if let entry = connections.removeValue(forKey: key) {
                uidByKey.removeValue(forKey: key)
                records.append(record(for: entry))
            }
        }
        return records.sorted { $0.ts < $1.ts }
    }

    private func record(for entry: Entry) -> ConnectionRecord {
        // Zeek semantics for ICMP: the message type occupies the
        // originator port column and the code the responder's.
        let originatorPort = entry.icmpType.map(UInt16.init) ?? entry.initiator.port
        let responderPort = entry.icmpCode.map(UInt16.init) ?? entry.responder.port
        let communityID = CommunityID.protocolNumber(for: entry.transport).flatMap {
            CommunityID.compute(
                proto: $0,
                sourceAddress: entry.initiator.address, sourcePort: entry.initiator.port,
                destinationAddress: entry.responder.address, destinationPort: entry.responder.port
            )
        }
        return ConnectionRecord(
            ts: entry.firstSeen.timeIntervalSince1970,
            uid: entry.uid,
            originatorAddress: entry.initiator.address,
            originatorPort: originatorPort,
            responderAddress: entry.responder.address,
            responderPort: responderPort,
            proto: entry.transport,
            service: entry.service,
            duration: entry.lastSeen.timeIntervalSince(entry.firstSeen),
            originatorBytes: entry.origBytes,
            responderBytes: entry.respBytes,
            connectionState: connectionState(entry),
            history: entry.history,
            originatorPackets: entry.origPackets,
            originatorIPBytes: entry.origIPBytes,
            responderPackets: entry.respPackets,
            responderIPBytes: entry.respIPBytes,
            communityID: communityID
        )
    }

    /// A first-cut, port-based service guess. Real protocol-derived
    /// service (from the analyzers) arrives with the event bus.
    private static func service(forPort port: UInt16) -> String? {
        switch port {
        case 80, 8080: "http"
        case 443: "ssl"
        case 53: "dns"
        case 22: "ssh"
        case 21: "ftp"
        case 23: "telnet"
        case 25, 587: "smtp"
        default: nil
        }
    }
}
