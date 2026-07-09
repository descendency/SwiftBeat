import Foundation
import Testing

@testable import SwiftBeatDetect
import SwiftBeatCore

/// Phase 19: `alert icmp` rules with `itype`/`icode`.
@Suite("ICMP rule matching")
struct IcmpRuleTests {
    private func icmpPacket(type: UInt8, code: UInt8 = 0) -> PacketInspection {
        PacketInspection(
            sourceAddress: "10.0.0.2",
            destinationAddress: "192.0.2.1",
            sourceIPv4: PacketInspection.parseIPv4("10.0.0.2"),
            destinationIPv4: PacketInspection.parseIPv4("192.0.2.1"),
            transport: .icmp,
            icmpType: type,
            icmpCode: code
        )
    }

    @Test("NumericTest parses Suricata's four comparison forms")
    func numericTestParsing() throws {
        #expect(try #require(NumericTest("8")).matches(8))
        #expect(!(try #require(NumericTest("8")).matches(9)))

        #expect(try #require(NumericTest("<8")).matches(7))
        #expect(!(try #require(NumericTest("<8")).matches(8)))

        #expect(try #require(NumericTest(">8")).matches(9))
        #expect(!(try #require(NumericTest(">8")).matches(8)))

        // Ranges are exclusive on both ends, as in Suricata.
        let range = try #require(NumericTest("2<>8"))
        #expect(range.matches(3) && range.matches(7))
        #expect(!range.matches(2) && !range.matches(8))

        #expect(NumericTest("eight") == nil)
    }

    @Test("itype and icode parse into typed matchers")
    func parsing() throws {
        let rule = try RuleParser.parse(
            #"alert icmp any any -> any any (msg:"ping"; itype:8; icode:0; sid:1;)"#
        )
        #expect(rule.icmpTypeTest == NumericTest("8"))
        #expect(rule.icmpCodeTest == NumericTest("0"))
    }

    @Test("An unparseable itype defers the rule instead of half-matching")
    func badValueDefers() throws {
        let rule = try RuleParser.parse(
            #"alert icmp any any -> any any (msg:"?"; itype:pings; sid:2;)"#
        )
        let engine = DetectionEngine(rules: [rule])
        #expect(engine.stats.deferredForKeyword == 1)
        #expect(engine.inspect(icmpPacket(type: 8)).isEmpty)
    }

    @Test("An icmp rule with itype matches only that message type")
    func typeMatching() throws {
        let rule = try RuleParser.parse(
            #"alert icmp any any -> any any (msg:"echo request"; itype:8; sid:3;)"#
        )
        let engine = DetectionEngine(rules: [rule])
        #expect(engine.stats.packetRules == 1)

        let alerts = engine.inspect(icmpPacket(type: 8))
        #expect(alerts.count == 1)
        #expect(alerts.first?.sid == 3)
        #expect(alerts.first?.proto == "icmp")

        #expect(engine.inspect(icmpPacket(type: 0)).isEmpty)
    }

    @Test("A bare icmp rule matches any ICMP packet, and ip rules see ICMP too")
    func bareIcmpAndIP() throws {
        let icmpRule = try RuleParser.parse(
            #"alert icmp any any -> any any (msg:"any icmp"; sid:4;)"#
        )
        let ipRule = try RuleParser.parse(
            #"alert ip any any -> any any (msg:"any ip"; sid:5;)"#
        )
        let engine = DetectionEngine(rules: [icmpRule, ipRule])

        let alerts = engine.inspect(icmpPacket(type: 3, code: 1))
        #expect(alerts.map(\.sid).sorted() == [4, 5])
    }

    @Test("An itype range rule uses exclusive bounds")
    func rangeMatching() throws {
        let rule = try RuleParser.parse(
            #"alert icmp any any -> any any (msg:"errors"; itype:2<>12; sid:6;)"#
        )
        let engine = DetectionEngine(rules: [rule])
        #expect(engine.inspect(icmpPacket(type: 3)).count == 1)
        #expect(engine.inspect(icmpPacket(type: 2)).isEmpty)
        #expect(engine.inspect(icmpPacket(type: 12)).isEmpty)
    }
}
