import Foundation
import Testing
@testable import SwiftBeatCore

/// Deterministic RNG (SplitMix64) so UID generation is testable.
private struct SeededRNG: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state = state &+ 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

@Suite("Connection UID")
struct ConnectionUIDTests {
    @Test("A UID is 'C' plus 17 base62 characters")
    func format() {
        var rng = SeededRNG(seed: 1)
        let uid = ConnectionUID.generate(using: &rng)
        #expect(uid.hasPrefix("C"))
        #expect(uid.count == 18)
        let base62 = Set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        #expect(uid.dropFirst().allSatisfy { base62.contains($0) })
    }

    @Test("Successive UIDs differ")
    func distinct() {
        var rng = SeededRNG(seed: 42)
        let a = ConnectionUID.generate(using: &rng)
        let b = ConnectionUID.generate(using: &rng)
        #expect(a != b)
    }
}

@Suite("Connection tracker")
struct ConnectionTrackerTests {
    private func ep(_ address: String, _ port: UInt16) -> Endpoint {
        Endpoint(address: address, port: port)
    }

    private func tcp(
        _ source: Endpoint, _ destination: Endpoint,
        syn: Bool = false, ack: Bool = false, fin: Bool = false, rst: Bool = false,
        payload: Int = 0, ip: Int = 64, at seconds: Double
    ) -> ConnectionPacket {
        ConnectionPacket(
            key: FlowKey(transport: "tcp", between: source, and: destination),
            source: source, destination: destination, transport: "tcp",
            ipBytes: ip, payloadBytes: payload,
            syn: syn, ack: ack, fin: fin, rst: rst,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    private func udp(
        _ source: Endpoint, _ destination: Endpoint, ip: Int = 72, at seconds: Double
    ) -> ConnectionPacket {
        ConnectionPacket(
            key: FlowKey(transport: "udp", between: source, and: destination),
            source: source, destination: destination, transport: "udp",
            ipBytes: ip, payloadBytes: 0,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    @Test("A full TCP handshake, data, and graceful close yields one SF record")
    func establishedAndClosed() {
        let c = ep("192.168.1.10", 50000)
        let s = ep("203.0.113.5", 80)
        var tracker = ConnectionTracker()
        var records: [ConnectionRecord] = []
        records += tracker.observe(tcp(c, s, syn: true, at: 0))
        records += tracker.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        records += tracker.observe(tcp(c, s, ack: true, at: 0.2))
        records += tracker.observe(tcp(c, s, ack: true, payload: 100, at: 0.3))
        records += tracker.observe(tcp(s, c, ack: true, payload: 200, at: 0.4))
        records += tracker.observe(tcp(c, s, ack: true, fin: true, at: 0.5))
        records += tracker.observe(tcp(s, c, ack: true, fin: true, at: 0.6))

        #expect(records.count == 1)
        let r = records[0]
        #expect(r.proto == "tcp")
        #expect(r.service == "http")
        #expect(r.originatorAddress == "192.168.1.10" && r.originatorPort == 50000)
        #expect(r.responderAddress == "203.0.113.5" && r.responderPort == 80)
        #expect(r.originatorPackets == 4 && r.responderPackets == 3)
        #expect(r.originatorBytes == 100 && r.responderBytes == 200)
        #expect(r.connectionState == "SF")
        #expect(r.history == "ShADdFf")
        #expect(abs(r.duration - 0.6) < 1e-6)
        #expect(r.uid.hasPrefix("C"))
    }

    @Test("A SYN with no reply is S0")
    func attemptNoReply() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 9999)
        var tracker = ConnectionTracker()
        _ = tracker.observe(tcp(c, s, syn: true, at: 0))
        let records = tracker.flush()
        #expect(records.count == 1)
        #expect(records[0].connectionState == "S0")
        #expect(records[0].history == "S")
    }

    @Test("A SYN answered by RST is REJ")
    func rejected() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var tracker = ConnectionTracker()
        var records: [ConnectionRecord] = []
        records += tracker.observe(tcp(c, s, syn: true, at: 0))
        records += tracker.observe(tcp(s, c, ack: true, rst: true, at: 0.1))
        #expect(records.count == 1)
        #expect(records[0].connectionState == "REJ")
    }

    @Test("A reset after establishment is RSTO")
    func resetByOriginator() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var tracker = ConnectionTracker()
        var records: [ConnectionRecord] = []
        records += tracker.observe(tcp(c, s, syn: true, at: 0))
        records += tracker.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        records += tracker.observe(tcp(c, s, ack: true, at: 0.2))
        records += tracker.observe(tcp(c, s, rst: true, at: 0.3))
        #expect(records.count == 1)
        #expect(records[0].connectionState == "RSTO")
    }

    @Test("UDP with a reply is SF; without, S0")
    func udpConnections() {
        let c = ep("10.0.0.1", 34000), s = ep("10.0.0.2", 53)
        var tracker = ConnectionTracker()
        _ = tracker.observe(udp(c, s, at: 0))
        _ = tracker.observe(udp(s, c, at: 0.05))
        var records = tracker.flush()
        #expect(records.count == 1)
        #expect(records[0].proto == "udp")
        #expect(records[0].service == "dns")
        #expect(records[0].connectionState == "SF")

        var tracker2 = ConnectionTracker()
        _ = tracker2.observe(udp(c, s, at: 0))
        records = tracker2.flush()
        #expect(records[0].connectionState == "S0")
    }

    @Test("Midstream traffic with no handshake is OTH")
    func midstream() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 443)
        var tracker = ConnectionTracker()
        _ = tracker.observe(tcp(c, s, ack: true, payload: 50, at: 0))
        _ = tracker.observe(tcp(s, c, ack: true, payload: 60, at: 0.1))
        let records = tracker.flush()
        #expect(records[0].connectionState == "OTH")
        #expect(records[0].service == "ssl")
    }

    @Test("An idle connection is expired after the timeout")
    func timeout() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var tracker = ConnectionTracker(configuration: .init(inactivityTimeout: .seconds(30)))
        _ = tracker.observe(tcp(c, s, syn: true, at: 0))
        // A packet for a different connection, 40s later, triggers expiry.
        let d = ep("10.0.0.3", 40001)
        let due = tracker.observe(tcp(d, s, syn: true, at: 40))
        #expect(due.count == 1)
        #expect(due[0].originatorPort == 40000)
        #expect(due[0].connectionState == "S0")
    }

    @Test("uid(for:) is stable per connection and noteService overrides the port guess")
    func uidAndService() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 8080)  // 8080 → http by port
        var tracker = ConnectionTracker()
        let key = FlowKey(transport: "tcp", between: c, and: s)

        _ = tracker.observe(tcp(c, s, syn: true, at: 0))
        let uid = tracker.uid(for: key)
        #expect(uid != nil)

        // The same connection keeps its UID across packets.
        _ = tracker.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        #expect(tracker.uid(for: key) == uid)

        // Analyzer-derived service replaces the port heuristic.
        tracker.noteService("ssl", for: key)
        let records = tracker.flush()
        #expect(records.first?.service == "ssl")
        #expect(records.first?.uid == uid)
    }
}

@Suite("Connection record encoding")
struct ConnectionRecordTests {
    private func sample() -> ConnectionRecord {
        ConnectionRecord(
            ts: 1_700_000_000.5, uid: "CabcABC0123456789",
            originatorAddress: "192.168.1.10", originatorPort: 50000,
            responderAddress: "203.0.113.5", responderPort: 80,
            proto: "tcp", service: "http", duration: 0.6,
            originatorBytes: 100, responderBytes: 200,
            connectionState: "SF", history: "ShADdFf",
            originatorPackets: 4, originatorIPBytes: 460,
            responderPackets: 3, responderIPBytes: 380
        )
    }

    @Test("The TSV line and header have matching column counts")
    func tsv() {
        let columns = sample().logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = ConnectionRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
        #expect(columns.count == 18)   // + community_id (Phase 32)
        #expect(String(columns[1]) == "CabcABC0123456789")   // uid
        #expect(String(columns[11]) == "SF")                  // conn_state
    }

    @Test("JSON uses Zeek field names")
    func jsonKeys() throws {
        let data = try JSONEncoder().encode(sample())
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(object["uid"] as? String == "CabcABC0123456789")
        #expect(object["id.orig_h"] as? String == "192.168.1.10")
        #expect(object["id.resp_p"] as? Int == 80)
        #expect(object["conn_state"] as? String == "SF")
        #expect(object["orig_pkts"] as? Int == 4)
        #expect(object["history"] as? String == "ShADdFf")
    }
}
