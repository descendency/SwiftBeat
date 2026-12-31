import Foundation
import SwiftFlowCore
import Testing
@testable import SwiftBeatCore
@testable import SwiftBeatDetect

/// Clear-text HTTP/2 on a port of HTTP/1.1 reaches everything that reads HTTP.
@Suite("HTTP/2 logging")
struct HTTP2LoggingTests {
    /// The transactions SwiftFlow makes of one HTTP/2 request on port 8080.
    private func transactions() -> [SwiftFlowCore.Transaction] {
        func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
            FlowEndpoint(address: IPAddress(address)!, port: port)
        }
        var registry = standardAnalyzers()
        let id = TCPConnectionID(client: endpoint("10.0.0.2", 50000), server: endpoint("10.0.0.3", 8080))
        let settings: [UInt8] = [0, 0, 0, 4, 0, 0, 0, 0, 0]
        // GET, the path /login, and the authority a.test. Then status 200.
        let fields = [0x82, 0x86, 0x04, 6] + Array("/login".utf8) + [0x01, 6] + Array("a.test".utf8)
        let request = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8) + settings
            + [0, 0, UInt8(fields.count), 1, 5, 0, 0, 0, 1] + fields
        let events: [TCPStreamEvent] = [
            .opened(id), .data(id, .clientToServer, Data(request)),
            .data(id, .serverToClient, Data(settings + [0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88])),
            .closed(id, .finished),
        ]
        return events.flatMap { registry.observe($0, at: .zero) }
    }

    @Test("The request is logged, and never the preface")
    func logs() throws {
        let transactions = transactions()
        #expect(transactions.map(\.type) == ["http2"])
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let eve = folder.appendingPathComponent("eve.json")
        let logs = LogSet(directory: folder.path, format: .json, evePath: eve.path)
        let time = CaptureTime(wallClock: Date(), offset: .zero)
        for transaction in transactions { logs.handle(.transaction(transaction, time)) }
        #expect(logs.totals.http == 1)
        #expect(logs.totals.eve == 1)
        let line = try String(contentsOf: folder.appendingPathComponent("http.log"), encoding: .utf8)
        #expect(line.contains("\"uri\":\"/login\"") && line.contains("\"host\":\"a.test\""))
        #expect(try String(contentsOf: eve, encoding: .utf8).contains("\"event_type\":\"http\""))
    }

    @Test("Rules, policies and intel see the request")
    func detection() throws {
        let transaction = try #require(transactions().first)
        let event = TransactionEvent(transaction: transaction)
        let engine = DetectionEngine(
            rules: RuleSet.parse(
                text: #"alert http any any -> any any (msg:"login"; http.uri; content:"/login"; sid:1;)"#
            ).rules)
        let inspectable = try #require(InspectableTransaction(event: event))
        #expect(engine.inspect(inspectable, at: Date()).map(\.sid) == [1])
        let policies = PolicyEvent.from(.transaction(event, Date()))
        #expect(policies.map(\.name) == ["http_request"])
        let intel = IntelStore.parse(text: "#fields\tindicator\tindicator_type\na.test\tIntel::DOMAIN\n")
        #expect(intel.notices(for: .transaction(event, Date())).count == 1)
    }
}
