import Foundation
import Testing
@testable import SwiftBeatCore

private final class EventLog: @unchecked Sendable {
    var connections: [ConnectionRecord] = []
    var transactions: [TransactionEvent] = []
    var packets = 0
}

@Suite("Analysis engine")
struct AnalysisEngineTests {
    @Test("One pass emits connection, packet, and UID-stamped transaction events")
    func endToEnd() async throws {
        let url = try PcapFixture.write(frames: [
            PcapFixture.dnsQueryFrame(),     // client → server:53
            PcapFixture.dnsResponseFrame(),  // server → client
            PcapFixture.tcpSynFrame(),       // a bare TCP SYN
        ])
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try openFileSource(path: url.path, filter: nil)

        let log = EventLog()
        var bus = EventBus()
        bus.subscribe { event in
            switch event {
            case .connection(let record): log.connections.append(record)
            case .transaction(let event, _): log.transactions.append(event)
            case .packet: log.packets += 1
            case .weird: break
            }
        }

        let engine = AnalysisEngine(registry: AnalyzerRegistry())
        let summary = try await engine.run(reader.packets(), bus: bus)

        #expect(summary.packets == 3)
        #expect(log.packets == 3)

        // Two connections: the DNS exchange (udp) and the TCP SYN.
        #expect(log.connections.count == 2)
        #expect(summary.connections == 2)

        // The DNS query becomes one transaction, stamped with the udp
        // connection's UID — the correlation that Phase 13 delivers.
        #expect(log.transactions.count == 1)
        let dns = log.transactions[0]
        #expect(dns.type == "dns")
        #expect(dns.uid != nil)

        let udpConnection = log.connections.first { $0.proto == "udp" }
        #expect(udpConnection != nil)
        #expect(dns.uid == udpConnection?.uid)
    }

    @Test("A transaction's uid round-trips through Codable")
    func uidCodable() throws {
        let event = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "1.1.1.1", port: 1),
            server: Endpoint(address: "2.2.2.2", port: 80),
            startSeconds: 0, durationMilliseconds: nil, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0, uid: "Cabc123"
        )
        let data = try JSONEncoder().encode(event)
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(object["uid"] as? String == "Cabc123")

        let decoded = try JSONDecoder().decode(TransactionEvent.self, from: data)
        #expect(decoded.uid == "Cabc123")
    }
}
