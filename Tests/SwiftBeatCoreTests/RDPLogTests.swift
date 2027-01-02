import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// What is written of remote desktops, in both layouts and for the policy.
@Suite("Remote desktop logs")
struct RDPLogTests {
    private let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 1000), offset: .zero)

    private func transaction(
        _ response: String?, facts: KeyValuePairs<String, String> = [:], details: KeyValuePairs<String, String> = [:],
        buffers: [TransactionField: String] = [:], status: Transaction.Status = .ok, type: String = "rdp"
    ) -> Transaction {
        var known = ProtocolFacts()
        for (name, value) in facts { known.add(name, value) }
        var notes = ProtocolDetails()
        for (name, value) in details { notes.add(name, value) }
        return Transaction(
            type: type, transport: .tcp, client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000),
            server: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 3389), start: .zero, latency: .milliseconds(5),
            status: status, query: "CONNECT", response: response, bytesOut: 0, bytesIn: 0, uid: "C1",
            buffers: buffers.mapValues { Array($0.utf8) }, details: notes, facts: [known])
    }

    /// The columns of the only line in Zeek's layout, without those that have no value.
    private func row(_ transaction: Transaction) throws -> [String: String] {
        var layout = ZeekLayout()
        let made = layout.rows(for: .transaction(transaction, time))
        let rows = try #require(made)
        #expect(rows.count == 1)
        let row = try #require(rows.first), schema = try #require(ZeekLayout.schema(of: "rdp"))
        #expect(row.log == "rdp" && Set(row.values.keys).isSubset(of: schema.columns.map(\.name)))
        let values = row.line(schema).split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        return Dictionary(uniqueKeysWithValues: zip(schema.columns.map(\.name), values)).filter { $0.value != "-" }
    }

    @Test("rdp.log has the names of what the numbers say")
    func columns() throws {
        let row = try row(
            transaction(
                "RDP",
                facts: [
                    "cookie": "ann", "security": "0", "client": "PC1", "build": "2600", "keyboard": "1033",
                    "product": "1-2", "width": "1280", "height": "800", "depth": "32", "channel": "rdpdr",
                    "channel": "cliprdr", "method": "2", "level": "2", "certificateType": "1", "isTemporary": "F",
                    "certificates": "0", "result": "0",
                ]))
        let expected = [
            "cookie": "ann", "result": "Success", "security_protocol": "RDP", "client_channels": "rdpdr,cliprdr",
            "keyboard_layout": "English - United States", "client_build": "RDP 5.1", "client_name": "PC1",
            "client_dig_product_id": "1-2", "desktop_width": "1280", "desktop_height": "800",
            "requested_color_depth": "32bit", "cert_type": "RSA", "cert_count": "0", "cert_permanent": "T",
            "encryption_level": "Client compatible", "encryption_method": "128bit",
        ]
        for (name, value) in expected { #expect(row[name] == value, "\(name)") }
    }

    @Test("Unknown numbers stay visible")
    func unknownNumbers() throws {
        let row = try row(
            transaction(
                "RDP",
                facts: [
                    "security": "4", "build": "22621", "keyboard": "4026532873", "depth": "7", "method": "16", "level": "9",
                ]))
        #expect(row["security_protocol"] == "security_protocol-4" && row["client_build"] == "client_build-22621")
        #expect(row["keyboard_layout"] == "English - United States (Best Guess for 4026532873)")
        #expect(row["requested_color_depth"] == "high_color_depth-7")
        #expect(row["encryption_method"] == "encryption_method-16" && row["encryption_level"] == "encryption_level-9")
        #expect(ZeekRDPNames.keyboard(65535) == "keyboard-65535")
    }

    @Test("TLS, and a refusal, are results")
    func results() throws {
        let tls = try row(transaction("HYBRID", facts: ["cookie": "", "security": "2", "isTLS": "T"]))
        #expect(tls["result"] == "encrypted" && tls["cookie"] == "(empty)" && tls["security_protocol"] == "HYBRID")
        let refused = try row(
            transaction("HYBRID_REQUIRED_BY_SERVER", facts: ["cookie": "ann", "failure": "5"], status: .error))
        #expect(refused["result"] == "HYBRID_REQUIRED_BY_SERVER" && refused["security_protocol"] == nil)
        // Nothing but a request is no line.
        var layout = ZeekLayout()
        let silent = layout.rows(for: .transaction(transaction(nil, status: .unanswered), time))
        #expect(silent?.isEmpty == true)
    }

    @Test("A login is known only if the secrets show it")
    func logins() {
        func events(_ transaction: Transaction) -> [PolicyEvent] {
            PolicyEvent.from(.transaction(TransactionEvent(transaction: transaction), Date()))
        }
        func login(_ transaction: Transaction) -> PolicyEvent? { events(transaction).first { $0.name == "login_attempt" } }
        let plain = transaction("HYBRID", facts: ["isTLS": "T"])
        #expect(login(plain) == nil)
        #expect(events(plain).contains { $0.name == "rdp_request" })
        let good = login(
            transaction("HYBRID", details: ["auth": "NTLM"], buffers: [.rdpUser: "ann", .rdpClientName: "PC1"]))
        #expect(good?["success"]?.boolValue == true && good?.string("user") == "ann")
        let bad = login(
            transaction("STATUS_LOGON_FAILURE", details: ["auth": "NTLM"], buffers: [.rdpUser: "ann"], status: .error))
        #expect(bad?["success"]?.boolValue == false && bad?.string("user") == "ann")
        // It ended before the answer.
        #expect(login(transaction("HYBRID", details: ["auth": "NTLM"], buffers: [.rdpUser: "ann"])) == nil)
    }
}
