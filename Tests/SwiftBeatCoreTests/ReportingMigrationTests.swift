import Foundation
import SwiftFlowCore
import Testing
@testable import SwiftBeatCore

@Suite("Native observation reporting")
struct ReportingMigrationTests {
    @Test("Both directions reach policy, intel and each file output exactly once")
    func files() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let eve = directory.appendingPathComponent("eve.json")
        let logs = LogSet(directory: directory.path, evePath: eve.path)
        let request = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 3\r\n\r\nabc"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndef"
        let packets = replay([
            PcapFixture.tcpFrame(fromClient: true, seq: 100, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 500, ack: 101, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 101, flags: .init(ack: true), payload: Array(request.utf8)),
            PcapFixture.tcpFrame(fromClient: false, seq: 501, flags: .init(ack: true), payload: Array(response.utf8)),
        ])
        let store = IntelStore.parse(text: "900150983cd24fb0d6963f7d28e17f72\tIntel::FILE_MD5")
        var bus = EventBus()
        bus.subscribe { event in
            guard case .transaction(let tx, _) = event, tx.type == "http" else { return }
            #expect(tx.files.map(\.fromClient) == [true, false])
            #expect(PolicyEvent.from(event).filter { $0.name == "file_hash" }.count == 2)
            #expect(store.notices(for: event).count == 1)
        }
        let summary = try await AnalysisEngine().run(packets, bus: bus, logs: logs)
        logs.close()
        #expect(summary.transactions == 1)
        #expect(logs.totals.files == 2)
        let lines = try String(contentsOf: directory.appendingPathComponent("files.log"), encoding: .utf8)
        #expect(lines.split(separator: "\n").map { String($0.split(separator: "\t")[4]) } == ["is_orig", "T", "F"])
        let json = try String(contentsOf: eve, encoding: .utf8)
        #expect(json.split(separator: "\n").filter { $0.contains("\"event_type\":\"fileinfo\"") }.count == 2)
    }

    @Test("QUIC SNI and JA4 survive projection into intelligence matching")
    func quic() {
        let tx = Transaction(type: "quic", transport: .udp,
            client: FlowEndpoint(address: IPAddress("192.0.2.1")!, port: 12345),
            server: FlowEndpoint(address: IPAddress("192.0.2.2")!, port: 443),
            start: .zero, latency: nil, status: .ok, query: nil, response: nil,
            bytesOut: 10, bytesIn: 0, buffers: [.tlsSni: Array("example.com".utf8), .tlsJa4: Array("q123".utf8)])
        let store = IntelStore.parse(text: "example.com\tIntel::DOMAIN\nq123\tIntel::JA4")
        #expect(store.notices(for: .transaction(TransactionEvent(transaction: tx), Date())).count == 2)
    }
}

extension ReportingMigrationTests {
    @Test("Document timestamps and endpoints survive native projection without inspection data")
    func documentCompatibility() throws {
        let tx = Transaction(type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("192.0.2.1")!, port: 12345),
            server: FlowEndpoint(address: IPAddress("192.0.2.2")!, port: 80),
            start: .milliseconds(1250), latency: .milliseconds(15), status: .ok,
            query: "GET /", response: "200", bytesOut: 10, bytesIn: 20, uid: "C1",
            buffers: [.httpCookie: Array("private".utf8)])
        let data = try JSONEncoder().encode(TransactionEvent(transaction: tx))
        let doc = try #require(JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(Set(doc.keys) == ["type", "transport", "client", "server", "startSeconds",
            "durationMilliseconds", "status", "query", "response", "bytesOut", "bytesIn", "uid"])
        #expect(doc["startSeconds"] as? Double == 1.25)
        #expect(doc["durationMilliseconds"] as? Double == 15)
        let decoded = try JSONDecoder().decode(TransactionEvent.self, from: data)
        #expect(decoded.client.address == "192.0.2.1")
        #expect(decoded.inspectionFields.isEmpty)
    }
}
