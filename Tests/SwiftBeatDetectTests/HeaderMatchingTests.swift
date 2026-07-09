import Testing
import SwiftBeatCore
@testable import SwiftBeatDetect

@Suite("Header matching")
struct HeaderMatchingTests {
    private let matcher = HeaderMatcher(variables: .standard)

    private func packet(
        src: String = "203.0.113.5", srcPort: UInt16? = 40000,
        dst: String = "192.168.1.10", dstPort: UInt16? = 80,
        transport: PacketInspection.Transport = .tcp
    ) -> PacketInspection {
        PacketInspection(
            sourceAddress: src,
            destinationAddress: dst,
            sourceIPv4: PacketInspection.parseIPv4(src),
            destinationIPv4: PacketInspection.parseIPv4(dst),
            isIPv6: false,
            transport: transport,
            sourcePort: srcPort,
            destinationPort: dstPort
        )
    }

    private func header(_ text: String) throws -> RuleHeader {
        try RuleParser.parse(text + " (sid:1;)").header
    }

    @Test("Protocol must match the transport")
    func proto() throws {
        #expect(matcher.matches(try header("alert tcp any any -> any any"), packet(transport: .tcp)))
        #expect(!matcher.matches(try header("alert udp any any -> any any"), packet(transport: .tcp)))
        // ip matches any transport.
        #expect(matcher.matches(try header("alert ip any any -> any any"), packet(transport: .udp)))
        // App-layer protocols don't match on the packet path.
        #expect(!matcher.matches(try header("alert http any any -> any any"), packet(transport: .tcp)))
    }

    @Test("Destination port must match")
    func destPort() throws {
        #expect(matcher.matches(try header("alert tcp any any -> any 80"), packet(dstPort: 80)))
        #expect(!matcher.matches(try header("alert tcp any any -> any 443"), packet(dstPort: 80)))
        #expect(matcher.matches(try header("alert tcp any any -> any [80,443]"), packet(dstPort: 443)))
        #expect(matcher.matches(try header("alert tcp any any -> any 1:1024"), packet(dstPort: 80)))
        #expect(!matcher.matches(try header("alert tcp any any -> any 1025:"), packet(dstPort: 80)))
    }

    @Test("CIDR containment on addresses")
    func cidr() throws {
        #expect(matcher.matches(try header("alert ip any any -> 192.168.0.0/16 any"), packet(dst: "192.168.1.10")))
        #expect(!matcher.matches(try header("alert ip any any -> 10.0.0.0/8 any"), packet(dst: "192.168.1.10")))
    }

    @Test("Negated address")
    func negation() throws {
        #expect(matcher.matches(try header("alert ip any any -> !10.0.0.0/8 any"), packet(dst: "192.168.1.10")))
        #expect(!matcher.matches(try header("alert ip any any -> !192.168.0.0/16 any"), packet(dst: "192.168.1.10")))
    }

    @Test("$HOME_NET resolves to RFC1918")
    func homeNetVariable() throws {
        // dst 192.168.1.10 is in HOME_NET; src 203.0.113.5 is not.
        #expect(matcher.matches(try header("alert ip any any -> $HOME_NET any"), packet()))
        #expect(!matcher.matches(try header("alert ip $HOME_NET any -> any any"), packet()))
    }

    @Test("Directional -> is orientation-sensitive; <> is not")
    func direction() throws {
        let p = packet(src: "192.168.1.10", srcPort: 50000, dst: "203.0.113.5", dstPort: 22)
        // Forward matches.
        #expect(matcher.matches(try header("alert tcp 192.168.1.10 any -> 203.0.113.5 22"), p))
        // Reversed does not, for ->.
        #expect(!matcher.matches(try header("alert tcp 203.0.113.5 22 -> 192.168.1.10 any"), p))
        // But <> matches either orientation.
        #expect(matcher.matches(try header("alert tcp 203.0.113.5 22 <> 192.168.1.10 any"), p))
    }

    @Test("match reports the orientation used")
    func orientation() throws {
        let p = packet(src: "192.168.1.10", srcPort: 50000, dst: "203.0.113.5", dstPort: 22)
        #expect(matcher.match(try header("alert tcp 192.168.1.10 any -> 203.0.113.5 22"), p) == .forward)
        // A <> rule written server→client matches this client→server packet in reverse.
        #expect(matcher.match(try header("alert tcp 203.0.113.5 22 <> 192.168.1.10 any"), p) == .reversed)
        #expect(matcher.match(try header("alert tcp 10.0.0.0/8 any -> any any"), p) == nil)
    }

    @Test("ICMP-style packet with no ports matches any-port rules only")
    func noPorts() throws {
        let p = packet(srcPort: nil, dstPort: nil, transport: .icmp)
        #expect(matcher.matches(try header("alert icmp any any -> any any"), p))
        #expect(!matcher.matches(try header("alert icmp any any -> any 80"), p))
    }
}
