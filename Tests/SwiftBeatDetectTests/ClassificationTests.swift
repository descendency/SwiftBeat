import Foundation
import Testing
@testable import SwiftBeatDetect

/// Phase 27: classification.config loading + fast.log rendering.
@Suite("Classification and fast.log")
struct ClassificationTests {
    private func alert(classtype: String? = nil, priority: Int? = nil) -> Alert {
        Alert(
            sid: 2001, rev: 3, action: "alert",
            message: "Test signature", classtype: classtype, priority: priority,
            proto: "tcp",
            sourceAddress: "10.0.0.2", sourcePort: 50000,
            destinationAddress: "203.0.113.5", destinationPort: 80,
            timestampSeconds: 1_700_000_000
        )
    }

    @Test("classification.config lines parse into categories and priorities")
    func parsing() {
        let text = """
            # Suricata classification config
            config classification: attempted-recon,Attempted Information Leak,2
            config classification: trojan-activity,A Network Trojan was Detected,1
            not a config line
            """
        let config = ClassificationConfig.parse(text: text)
        #expect(config.count == 2)
        #expect(config["attempted-recon"]?.description == "Attempted Information Leak")
        #expect(config["attempted-recon"]?.priority == 2)
        #expect(config["trojan-activity"]?.priority == 1)
        #expect(config["unknown"] == nil)
    }

    @Test("fast.log uses the classification description and priority")
    func fastLogWithClassification() {
        let config = ClassificationConfig(entries: [
            "trojan-activity": .init(description: "A Network Trojan was Detected", priority: 1)
        ])
        let line = alert(classtype: "trojan-activity").fastLogLine(classifications: config)
        #expect(line.contains("[1:2001:3]"))
        #expect(line.contains("Test signature"))
        #expect(line.contains("[Classification: A Network Trojan was Detected]"))
        #expect(line.contains("[Priority: 1]"))
        #expect(line.contains("{TCP} 10.0.0.2:50000 -> 203.0.113.5:80"))
    }

    @Test("A rule's own priority overrides the classification default")
    func rulePriorityWins() {
        let config = ClassificationConfig(entries: [
            "trojan-activity": .init(description: "Trojan", priority: 1)
        ])
        let line = alert(classtype: "trojan-activity", priority: 3).fastLogLine(classifications: config)
        #expect(line.contains("[Priority: 3]"))
    }

    @Test("fast.log falls back gracefully with no classification")
    func fastLogNoClassification() {
        let line = alert().fastLogLine()
        #expect(line.contains("[Classification: (null)]"))
        #expect(line.contains("[Priority: 3]"))  // Suricata default
    }
}
