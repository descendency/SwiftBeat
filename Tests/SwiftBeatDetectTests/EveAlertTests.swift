import Foundation
import Testing
@testable import SwiftBeatDetect

@Suite("EVE JSON alert output")
struct EveAlertTests {
    private func sampleAlert(
        action: String = "alert", priority: Int? = 2, proto: String = "tcp"
    ) -> Alert {
        Alert(
            sid: 1000002, rev: 3, action: action,
            message: "Admin panel access", classtype: "web-application-attack",
            priority: priority, proto: proto,
            sourceAddress: "192.168.1.10", sourcePort: 50000,
            destinationAddress: "203.0.113.5", destinationPort: 80,
            timestampSeconds: 1_700_000_000.5
        )
    }

    private func json(_ alert: Alert) throws -> [String: Any] {
        let data = try JSONEncoder().encode(EveAlert(from: alert))
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    @Test("Top-level fields use Suricata's names and shape")
    func topLevel() throws {
        let object = try json(sampleAlert())
        #expect(object["event_type"] as? String == "alert")
        #expect(object["src_ip"] as? String == "192.168.1.10")
        #expect(object["src_port"] as? Int == 50000)
        #expect(object["dest_ip"] as? String == "203.0.113.5")
        #expect(object["dest_port"] as? Int == 80)
        #expect(object["proto"] as? String == "TCP")
        #expect((object["timestamp"] as? String)?.contains("T") == true)
    }

    @Test("The nested alert object carries signature metadata")
    func alertBody() throws {
        let object = try json(sampleAlert())
        let alert = object["alert"] as! [String: Any]
        #expect(alert["signature_id"] as? Int == 1000002)
        #expect(alert["rev"] as? Int == 3)
        #expect(alert["signature"] as? String == "Admin panel access")
        #expect(alert["category"] as? String == "web-application-attack")
        #expect(alert["severity"] as? Int == 2)
        #expect(alert["action"] as? String == "allowed")
    }

    @Test("drop/reject actions render as blocked")
    func blockedAction() throws {
        let alert = try json(sampleAlert(action: "drop"))["alert"] as! [String: Any]
        #expect(alert["action"] as? String == "blocked")
    }

    @Test("A rule with no priority defaults to severity 3")
    func defaultSeverity() throws {
        let alert = try json(sampleAlert(priority: nil))["alert"] as! [String: Any]
        #expect(alert["severity"] as? Int == 3)
    }
}
