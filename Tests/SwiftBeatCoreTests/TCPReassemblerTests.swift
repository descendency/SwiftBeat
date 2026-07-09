import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("TCP reassembler")
struct TCPReassemblerTests {
    private let client = Endpoint(address: "10.0.0.2", port: 49152)
    private let server = Endpoint(address: "93.184.216.34", port: 80)

    private var key: FlowKey {
        FlowKey(transport: "tcp", between: client, and: server)
    }

    private func segment(
        fromClient: Bool,
        seq: UInt32,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        payload: String = ""
    ) -> TCPSegment {
        TCPSegment(
            key: key,
            source: fromClient ? client : server,
            destination: fromClient ? server : client,
            sequence: seq,
            syn: syn,
            ack: ack,
            fin: fin,
            rst: rst,
            payload: Data(payload.utf8)
        )
    }

    private let t0 = Date(timeIntervalSince1970: 0)
    private func t(_ seconds: Double) -> Date {
        Date(timeIntervalSince1970: seconds)
    }

    /// Collects all `.data` payloads for a direction into a string.
    private func text(
        _ events: [TCPStreamEvent],
        _ direction: TCPDirection
    ) -> String {
        events.reduce(into: Data()) { acc, event in
            if case let .data(_, eventDirection, data) = event, eventDirection == direction {
                acc.append(data)
            }
        }.reduce(into: "") { $0.append(Character(UnicodeScalar($1))) }
    }

    @Test("In-order segments deliver in order")
    func inOrder() {
        var r = TCPReassembler()
        var events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += r.observe(segment(fromClient: true, seq: 1001, payload: "GET "), at: t(1))
        events += r.observe(segment(fromClient: true, seq: 1005, payload: "/ HTTP"), at: t(2))
        #expect(text(events, .clientToServer) == "GET / HTTP")
    }

    @Test("Out-of-order segments are buffered then delivered in order")
    func outOfOrder() {
        var r = TCPReassembler()
        var events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        // Second half arrives first. "hello" (below) occupies 1001..1005,
        // so the contiguous continuation starts at 1006.
        events += r.observe(segment(fromClient: true, seq: 1006, payload: "world"), at: t(1))
        // Nothing delivered yet — there's a gap.
        #expect(text(events, .clientToServer) == "")
        // First half fills the gap; both now deliver in order.
        events += r.observe(segment(fromClient: true, seq: 1001, payload: "hello"), at: t(2))
        #expect(text(events, .clientToServer) == "helloworld")
    }

    @Test("Pure retransmissions are not delivered twice")
    func retransmission() {
        var r = TCPReassembler()
        var events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += r.observe(segment(fromClient: true, seq: 1001, payload: "data"), at: t(1))
        events += r.observe(segment(fromClient: true, seq: 1001, payload: "data"), at: t(2))
        #expect(text(events, .clientToServer) == "data")
    }

    @Test("Overlapping segments deliver only the new bytes")
    func overlap() {
        var r = TCPReassembler()
        var events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += r.observe(segment(fromClient: true, seq: 1001, payload: "abcde"), at: t(1))
        // Overlaps the last two bytes of the previous segment.
        events += r.observe(segment(fromClient: true, seq: 1004, payload: "defgh"), at: t(2))
        #expect(text(events, .clientToServer) == "abcdefgh")
    }

    @Test("Exceeding the buffer cap abandons the gap and reports it")
    func gapFlush() {
        var r = TCPReassembler(configuration: .init(maxBufferedBytesPerStream: 4))
        var events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        // A segment past a gap, larger than the 4-byte cap: the gap
        // (seq 1001..1010) is abandoned and this data delivered.
        events += r.observe(segment(fromClient: true, seq: 1010, payload: "abcde"), at: t(1))

        let gap = events.contains {
            if case let .gap(_, direction, length) = $0 {
                return direction == .clientToServer && length == 9
            }
            return false
        }
        #expect(gap)
        #expect(text(events, .clientToServer) == "abcde")
    }

    @Test("Clean FIN in both directions closes the connection")
    func cleanClose() {
        var r = TCPReassembler()
        _ = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        _ = r.observe(segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(1))
        // Client sends data then FIN.
        _ = r.observe(segment(fromClient: true, seq: 1001, payload: "hi"), at: t(2))
        _ = r.observe(segment(fromClient: true, seq: 1003, fin: true), at: t(3))
        // Server FIN with no data completes the close.
        let events = r.observe(segment(fromClient: false, seq: 5001, fin: true), at: t(4))

        let closed = events.contains {
            if case .closed(_, .finished) = $0 { return true }
            return false
        }
        #expect(closed)
        #expect(r.activeConnectionCount == 0)
    }

    @Test("RST closes the connection immediately")
    func resetClose() {
        var r = TCPReassembler()
        _ = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        let events = r.observe(segment(fromClient: false, seq: 5000, rst: true), at: t(1))
        let reset = events.contains {
            if case .closed(_, .reset) = $0 { return true }
            return false
        }
        #expect(reset)
        #expect(r.activeConnectionCount == 0)
    }

    @Test("An idle connection times out when later traffic arrives")
    func idleTimeout() {
        var r = TCPReassembler(configuration: .init(idleTimeout: .seconds(30)))
        _ = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)

        // A different connection's SYN, 31 s later, sweeps the idle one.
        let otherClient = Endpoint(address: "10.0.0.9", port: 51000)
        let otherServer = Endpoint(address: "1.1.1.1", port: 443)
        let otherKey = FlowKey(transport: "tcp", between: otherClient, and: otherServer)
        let other = TCPSegment(
            key: otherKey,
            source: otherClient,
            destination: otherServer,
            sequence: 7000,
            syn: true
        )
        let events = r.observe(other, at: t(31))

        let timedOut = events.contains {
            if case .closed(_, .timedOut) = $0 { return true }
            return false
        }
        #expect(timedOut)
        #expect(r.activeConnectionCount == 1)  // only the new one remains
    }

    @Test("Client is the SYN sender, not the SYN-ACK sender")
    func clientIdentification() {
        var r = TCPReassembler()
        // Handshake seen starting from the server's SYN-ACK would be
        // ambiguous, so verify the normal case: client SYN first.
        let events = r.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        guard case let .opened(id) = events.first else {
            Issue.record("expected an opened event")
            return
        }
        #expect(id.client == client)
        #expect(id.server == server)
    }

    @Test("Mid-stream capture (no SYN) still reassembles from a baseline")
    func midStreamNoSYN() {
        var r = TCPReassembler()
        // First segment ever seen carries data, no SYN.
        var events = r.observe(segment(fromClient: true, seq: 3000, payload: "mid"), at: t0)
        events += r.observe(segment(fromClient: true, seq: 3003, payload: "stream"), at: t(1))
        #expect(text(events, .clientToServer) == "midstream")
    }
}
