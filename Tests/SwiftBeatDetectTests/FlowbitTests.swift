import Foundation
import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

/// Phase 25: `flowbits` cross-rule state on the flow.
@Suite("Flowbits")
struct FlowbitTests {
    private func engine(_ ruleLines: String) -> DetectionEngine {
        DetectionEngine(rules: RuleSet.parse(text: ruleLines).rules)
    }

    private func packet(
        payload: String,
        src: String = "10.0.0.2", srcPort: UInt16 = 50000,
        dst: String = "203.0.113.5", dstPort: UInt16 = 80
    ) -> PacketInspection {
        PacketInspection(
            sourceAddress: src, destinationAddress: dst,
            sourceIPv4: PacketInspection.parseIPv4(src),
            destinationIPv4: PacketInspection.parseIPv4(dst),
            transport: .tcp,
            sourcePort: srcPort, destinationPort: dstPort,
            payload: Data(payload.utf8)
        )
    }

    @Test("flowbits commands parse")
    func parsing() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"x"; flowbits:set,auth; flowbits:noalert; sid:1;)"#
        )
        #expect(rule.flowbitCommands == [.set("auth"), .noalert])
        #expect(rule.flowbitNoAlert)
    }

    @Test("A noalert setter is silent, and a later isset rule then fires")
    func setThenIsset() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"LOGIN"; flowbits:set,auth; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"SECRET"; flowbits:isset,auth; sid:2;)
            """)
        let store = FlowbitStore()

        // The setter matches but emits nothing (noalert).
        #expect(e.inspect(packet(payload: "LOGIN"), flowbits: store).isEmpty)
        #expect(store.trackedFlowCount == 1)

        // Same flow, now the bit is set → the reader fires.
        let alerts = e.inspect(packet(payload: "SECRET here"), flowbits: store)
        #expect(alerts.map(\.sid) == [2])
    }

    @Test("An isset rule stays silent until the bit is set")
    func issetWithoutSetIsSilent() {
        let e = engine(
            #"alert tcp any any -> any 80 (content:"SECRET"; flowbits:isset,auth; sid:2;)"#
        )
        let store = FlowbitStore()
        #expect(e.inspect(packet(payload: "SECRET"), flowbits: store).isEmpty)
    }

    @Test("isnotset fires only while the bit is absent")
    func isnotset() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"START"; flowbits:set,seen; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"PROBE"; flowbits:isnotset,seen; sid:2;)
            """)
        let store = FlowbitStore()

        // Before the setter: isnotset holds → fires.
        #expect(e.inspect(packet(payload: "PROBE"), flowbits: store).map(\.sid) == [2])
        // Set the bit.
        #expect(e.inspect(packet(payload: "START"), flowbits: store).isEmpty)
        // After the setter: isnotset no longer holds → silent.
        #expect(e.inspect(packet(payload: "PROBE"), flowbits: store).isEmpty)
    }

    @Test("Bits are isolated per flow")
    func flowsIsolated() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"LOGIN"; flowbits:set,auth; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"SECRET"; flowbits:isset,auth; sid:2;)
            """)
        let store = FlowbitStore()

        // Set on flow A (client port 50000).
        _ = e.inspect(packet(payload: "LOGIN", srcPort: 50000), flowbits: store)
        // A different client port is a different flow — bit not set there.
        #expect(e.inspect(packet(payload: "SECRET", srcPort: 60000), flowbits: store).isEmpty)
        // The original flow still has it.
        #expect(e.inspect(packet(payload: "SECRET", srcPort: 50000), flowbits: store).map(\.sid) == [2])
    }

    @Test("A bit set on one direction is visible on the reply")
    func bidirectional() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"LOGIN"; flowbits:set,auth; flowbits:noalert; sid:1;)
            alert tcp any any -> any any (content:"WELCOME"; flowbits:isset,auth; sid:2;)
            """)
        let store = FlowbitStore()
        // Request client→server sets the bit.
        _ = e.inspect(packet(payload: "LOGIN", src: "10.0.0.2", srcPort: 50000,
                             dst: "203.0.113.5", dstPort: 80), flowbits: store)
        // Reply server→client (swapped endpoints) sees the same flow.
        let reply = packet(payload: "WELCOME", src: "203.0.113.5", srcPort: 80,
                           dst: "10.0.0.2", dstPort: 50000)
        #expect(e.inspect(reply, flowbits: store).map(\.sid) == [2])
    }

    @Test("unset clears a previously set bit")
    func unset() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"IN"; flowbits:set,auth; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"OUT"; flowbits:unset,auth; flowbits:noalert; sid:2;)
            alert tcp any any -> any 80 (content:"CHECK"; flowbits:isset,auth; sid:3;)
            """)
        let store = FlowbitStore()
        _ = e.inspect(packet(payload: "IN"), flowbits: store)
        #expect(e.inspect(packet(payload: "CHECK"), flowbits: store).map(\.sid) == [3])
        _ = e.inspect(packet(payload: "OUT"), flowbits: store)
        #expect(e.inspect(packet(payload: "CHECK"), flowbits: store).isEmpty)
    }

    // MARK: flowint

    @Test("flowint commands parse into mutate and gate forms")
    func flowintParsing() throws {
        let add = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"x"; flowint:hits,+,1; flowbits:noalert; sid:1;)"#
        )
        #expect(add.flowintCommands == [FlowintCommand(name: "hits", op: .add, value: 1)])
        #expect(add.flowintCommands.first?.isGate == false)

        let gate = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"x"; flowint:hits,>,3; sid:2;)"#
        )
        #expect(gate.flowintCommands.first?.isGate == true)
    }

    @Test("A flowint counter accumulates and gates a separate rule")
    func flowintThreshold() {
        // Count each probe; a CHECK packet alerts once the counter > 3.
        let e = engine("""
            alert tcp any any -> any 80 (content:"PROBE"; flowint:hits,+,1; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"CHECK"; flowint:hits,>,3; sid:2;)
            """)
        let store = FlowbitStore()

        // Three probes: counter reaches 3, gate (>3) not satisfied yet.
        for _ in 1...3 {
            #expect(e.inspect(packet(payload: "PROBE"), flowbits: store).isEmpty)
        }
        #expect(e.inspect(packet(payload: "CHECK"), flowbits: store).isEmpty)

        // A fourth probe pushes it to 4, and now CHECK fires.
        #expect(e.inspect(packet(payload: "PROBE"), flowbits: store).isEmpty)
        #expect(e.inspect(packet(payload: "CHECK"), flowbits: store).map(\.sid) == [2])
    }

    @Test("Without a store, isset never matches and setters stay silent")
    func noStoreDegradesSafely() {
        let e = engine("""
            alert tcp any any -> any 80 (content:"LOGIN"; flowbits:set,auth; flowbits:noalert; sid:1;)
            alert tcp any any -> any 80 (content:"SECRET"; flowbits:isset,auth; sid:2;)
            """)
        // No FlowbitStore passed: the setter is silent (noalert) and the
        // isset rule can never confirm its bit.
        #expect(e.inspect(packet(payload: "LOGIN")).isEmpty)
        #expect(e.inspect(packet(payload: "SECRET")).isEmpty)
    }

    @Test("remove clears finished flows and maxFlows bounds live-capture growth")
    func evictionAndRemoval() {
        let store = FlowbitStore(maxFlows: 3)
        let k1 = FlowKey(transport: "tcp", between: Endpoint(address: "10.0.0.1", port: 1), and: Endpoint(address: "1.1.1.1", port: 80))
        let k2 = FlowKey(transport: "tcp", between: Endpoint(address: "10.0.0.1", port: 2), and: Endpoint(address: "1.1.1.1", port: 80))
        let k3 = FlowKey(transport: "tcp", between: Endpoint(address: "10.0.0.1", port: 3), and: Endpoint(address: "1.1.1.1", port: 80))
        let k4 = FlowKey(transport: "tcp", between: Endpoint(address: "10.0.0.1", port: 4), and: Endpoint(address: "1.1.1.1", port: 80))

        store.set(k1, "a")
        store.set(k2, "b")
        store.setFlowint(k3, "n", 7)
        #expect(store.trackedFlowCount == 3)

        // Adding a 4th flow evicts the oldest (k1).
        store.set(k4, "d")
        #expect(store.trackedFlowCount == 3)
        #expect(!store.isSet(k1, "a"))
        #expect(store.isSet(k4, "d"))

        // Explicit removal on connection close clears both bits and ints.
        store.remove(k3)
        #expect(store.flowint(k3, "n") == nil)
        #expect(store.trackedFlowCount == 2)
    }
}
