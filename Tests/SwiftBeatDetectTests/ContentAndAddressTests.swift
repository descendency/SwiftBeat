import Testing
@testable import SwiftBeatDetect

@Suite("Content decoding")
struct ContentDecodingTests {
    @Test("Plain ASCII decodes to its bytes")
    func plainAscii() throws {
        #expect(try ContentDecoder.decode("GET") == [0x47, 0x45, 0x54])
    }

    @Test("Hex sections decode to bytes")
    func hexSection() throws {
        #expect(try ContentDecoder.decode("|00 01 FF|") == [0x00, 0x01, 0xFF])
    }

    @Test("Mixed literal and hex")
    func mixed() throws {
        #expect(try ContentDecoder.decode("A|00|B") == [0x41, 0x00, 0x42])
    }

    @Test("Escapes produce literal bytes")
    func escapes() throws {
        #expect(try ContentDecoder.decode("a\\;b") == [0x61, 0x3B, 0x62])
        #expect(try ContentDecoder.decode("a\\\"b") == [0x61, 0x22, 0x62])
    }

    @Test("A trailing backslash is a literal backslash, not an error")
    func trailingBackslash() throws {
        #expect(try ContentDecoder.decode("path\\") == Array("path".utf8) + [0x5C])
    }

    @Test("An unknown escape keeps the backslash literally")
    func unknownEscape() throws {
        // \d is not a content escape; the backslash stays literal.
        #expect(try ContentDecoder.decode("\\d") == [0x5C, 0x64])
    }

    @Test("Odd hex digit count is rejected")
    func oddHex() {
        #expect(throws: RuleParseFailure.self) {
            try ContentDecoder.decode("|0|")
        }
    }

    @Test("Unterminated hex section is rejected")
    func unterminatedHex() {
        #expect(throws: RuleParseFailure.self) {
            try ContentDecoder.decode("|00 01")
        }
    }
}

@Suite("Address and port parsing")
struct AddressPortTests {
    @Test("any and variables")
    func anyAndVariable() throws {
        #expect(try RuleParser.parseAddress("any") == .any)
        #expect(try RuleParser.parseAddress("$HOME_NET") == .variable("$HOME_NET"))
    }

    @Test("IPv4 host and CIDR")
    func ipv4() throws {
        guard case let .ipv4(host) = try RuleParser.parseAddress("192.168.1.10") else {
            Issue.record("expected ipv4"); return
        }
        #expect(host.prefixLength == 32)
        #expect(host.contains(IPv4Network("192.168.1.10")!.address))

        guard case let .ipv4(net) = try RuleParser.parseAddress("10.0.0.0/8") else {
            Issue.record("expected ipv4 cidr"); return
        }
        #expect(net.prefixLength == 8)
        #expect(net.contains(IPv4Network("10.5.6.7")!.address))
        #expect(!net.contains(IPv4Network("11.0.0.1")!.address))
    }

    @Test("Negation and lists")
    func negationAndList() throws {
        #expect(try RuleParser.parseAddress("!192.168.1.1")
            == .negated(.ipv4(IPv4Network("192.168.1.1")!)))

        let list = try RuleParser.parseAddress("[10.0.0.0/8,192.168.0.0/16]")
        guard case let .list(items) = list else { Issue.record("expected list"); return }
        #expect(items.count == 2)
    }

    @Test("IPv6 is preserved verbatim")
    func ipv6() throws {
        #expect(try RuleParser.parseAddress("2001:db8::1") == .ipv6("2001:db8::1"))
    }

    @Test("Ports: single, range, list, negation")
    func ports() throws {
        #expect(try RuleParser.parsePort("80") == .single(80))
        #expect(try RuleParser.parsePort("1024:") == .range(lower: 1024, upper: nil))
        #expect(try RuleParser.parsePort(":1024") == .range(lower: nil, upper: 1024))
        #expect(try RuleParser.parsePort("80:443") == .range(lower: 80, upper: 443))
        #expect(try RuleParser.parsePort("!80") == .negated(.single(80)))

        let list = try RuleParser.parsePort("[80,443,8080]")
        guard case let .list(items) = list else { Issue.record("expected list"); return }
        #expect(items.count == 3)
    }

    @Test("Invalid port is rejected")
    func invalidPort() {
        #expect(throws: RuleParseFailure.self) {
            _ = try RuleParser.parsePort("99999")
        }
    }
}
