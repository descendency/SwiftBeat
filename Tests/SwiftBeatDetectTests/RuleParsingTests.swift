import Testing
@testable import SwiftBeatDetect

@Suite("Rule parsing")
struct RuleParsingTests {
    @Test("A complete header parses into typed fields")
    func header() throws {
        let rule = try RuleParser.parse(
            #"alert tcp $HOME_NET any -> $EXTERNAL_NET 80 (msg:"x"; sid:1;)"#
        )
        #expect(rule.header.action == .alert)
        #expect(rule.header.proto == .tcp)
        #expect(rule.header.source == .variable("$HOME_NET"))
        #expect(rule.header.sourcePort == .any)
        #expect(rule.header.direction == .toDestination)
        #expect(rule.header.destination == .variable("$EXTERNAL_NET"))
        #expect(rule.header.destinationPort == .single(80))
    }

    @Test("Bidirectional direction parses")
    func bidirectional() throws {
        let rule = try RuleParser.parse(#"alert tls any any <> any 443 (sid:2;)"#)
        #expect(rule.header.direction == .bidirectional)
        #expect(rule.header.proto == .tls)
    }

    @Test("Meta fields are captured")
    func meta() throws {
        let rule = try RuleParser.parse(
            #"alert http any any -> any any (msg:"hello world"; classtype:trojan-activity; priority:2; sid:1000001; rev:4;)"#
        )
        #expect(rule.meta.sid == 1000001)
        #expect(rule.meta.rev == 4)
        #expect(rule.meta.message == "hello world")
        #expect(rule.meta.classtype == "trojan-activity")
        #expect(rule.meta.priority == 2)
    }

    @Test("A msg containing escaped quotes and semicolons parses whole")
    func trickyMsg() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (msg:"a \"quote\" and \; semicolon"; sid:3;)"#
        )
        #expect(rule.meta.message == #"a "quote" and ; semicolon"#)
    }

    @Test("Content with modifiers folds into one ContentMatch")
    func contentModifiers() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"admin"; nocase; depth:20; offset:2; sid:4;)"#
        )
        let contents = rule.contentMatches
        #expect(contents.count == 1)
        #expect(contents[0].pattern == Array("admin".utf8))
        #expect(contents[0].nocase)
        #expect(contents[0].depth == 20)
        #expect(contents[0].offset == 2)
        #expect(contents[0].buffer == .payload)
    }

    @Test("Negated content is flagged")
    func negatedContent() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:!"GET"; sid:5;)"#
        )
        #expect(rule.contentMatches.first?.negated == true)
    }

    @Test("A dotted sticky buffer applies to following content")
    func stickyBuffer() throws {
        let rule = try RuleParser.parse(
            #"alert http any any -> any any (http.uri; content:"/admin"; sid:6;)"#
        )
        #expect(rule.contentMatches.first?.buffer == .httpUri)
        #expect(rule.contentMatches.first?.pattern == Array("/admin".utf8))
    }

    @Test("A legacy underscore modifier applies to the preceding content")
    func legacyModifier() throws {
        let rule = try RuleParser.parse(
            #"alert http any any -> any any (content:"GET"; http_method; content:"/x"; http_uri; sid:7;)"#
        )
        let contents = rule.contentMatches
        #expect(contents.count == 2)
        #expect(contents[0].buffer == .httpMethod)
        #expect(contents[1].buffer == .httpUri)
    }

    @Test("Multiple contents on one sticky buffer all inherit it")
    func multipleContentsOneBuffer() throws {
        let rule = try RuleParser.parse(
            #"alert dns any any -> any any (dns.query; content:"evil"; content:".com"; sid:8;)"#
        )
        let contents = rule.contentMatches
        #expect(contents.count == 2)
        #expect(contents.allSatisfy { $0.buffer == .dnsQuery })
    }

    @Test("flow is parsed into a FlowSpec")
    func flow() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (flow:to_server,established; sid:9;)"#
        )
        let flow = rule.matchers.compactMap { matcher -> FlowSpec? in
            if case let .flow(spec) = matcher { spec } else { nil }
        }.first
        #expect(flow?.toServer == true)
        #expect(flow?.established == true)
        #expect(flow?.toClient == false)
    }

    @Test("Unrecognized keywords are preserved, not fatal")
    func unsupportedKept() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"x"; byte_test:4,>,1000,0; isdataat:50; sid:10;)"#
        )
        let unsupported = rule.matchers.compactMap { matcher -> String? in
            if case let .unsupported(keyword, _) = matcher { keyword } else { nil }
        }
        #expect(unsupported.contains("byte_test"))
        #expect(unsupported.contains("isdataat"))
        // The content still parsed alongside them.
        #expect(rule.contentMatches.count == 1)
    }

    @Test("hex content in a rule decodes")
    func hexContentInRule() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"|DE AD BE EF|"; sid:11;)"#
        )
        #expect(rule.contentMatches.first?.pattern == [0xDE, 0xAD, 0xBE, 0xEF])
    }

    @Test("A msg with an unescaped internal quote still parses")
    func unescapedInternalQuote() throws {
        // A few real ET rules contain an unescaped double quote in the
        // message. The escape-based tokenizer splits on the semicolon
        // regardless, so the rule still parses.
        let rule = try RuleParser.parse(
            #"alert http any any -> any any (msg:"ET PHISHING "Unhide" campaign"; content:"x"; sid:20;)"#
        )
        #expect(rule.meta.sid == 20)
        #expect(rule.contentMatches.first?.pattern == Array("x".utf8))
    }

    @Test("metadata is captured as informational entries")
    func metadata() throws {
        let rule = try RuleParser.parse(
            #"alert tcp any any -> any any (content:"x"; metadata:former_category MALWARE, created_at 2020_01_01; sid:21;)"#
        )
        #expect(rule.meta.metadata.contains("former_category MALWARE"))
        #expect(rule.meta.metadata.contains("created_at 2020_01_01"))
        // metadata is interpreted, so it is not on the unsupported list.
        let set = RuleSet(rules: [rule], errors: [], ruleLines: 1)
        #expect(set.unsupportedKeywordFrequency["metadata"] == nil)
    }

    @Test("A rule without sid is rejected")
    func missingSID() {
        #expect(throws: RuleParseFailure.self) {
            _ = try RuleParser.parse(#"alert tcp any any -> any any (msg:"no sid";)"#)
        }
    }

    @Test("A malformed header is rejected")
    func malformedHeader() {
        #expect(throws: RuleParseFailure.self) {
            _ = try RuleParser.parse(#"alert tcp any -> any any (sid:1;)"#)  // 6 fields
        }
    }

    @Test("Header address and port lists with spaces parse cleanly")
    func spacedHeaderLists() throws {
        let rule = try RuleParser.parse(
            #"alert tcp [10.0.0.0/8, 192.168.0.0/16] any -> $EXTERNAL_NET [80, 443] (msg:"spaced"; sid:30;)"#
        )
        #expect(rule.header.source == .list([
            .ipv4(IPv4Network("10.0.0.0/8")!),
            .ipv4(IPv4Network("192.168.0.0/16")!),
        ]))
        #expect(rule.header.destinationPort == .list([.single(80), .single(443)]))
    }

    @Test("Unknown dotted keyword with a value is preserved as unsupported")
    func unknownDottedKeywordWithValue() throws {
        let rule = try RuleParser.parse(
            #"alert tls any any -> any any (msg:"old tls"; tls.version:1.0; sid:31;)"#
        )
        let hasUnsupported = rule.matchers.contains {
            if case .unsupported(keyword: "tls.version", value: "1.0") = $0 { return true }
            return false
        }
        #expect(hasUnsupported)
    }
}
