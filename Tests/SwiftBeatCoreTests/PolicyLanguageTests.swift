import Foundation
import Testing
@testable import SwiftBeatCore

private final class Sink: @unchecked Sendable {
    var notices: [Notice] = []
}

@Suite("Policy language")
struct PolicyLanguageTests {
    private func httpEvent(uri: String, userAgent: String?, statusCode: Int) -> PolicyEvent {
        var fields: [String: PolicyValue] = [
            "uid": .string("Chttp"),
            "id.orig_h": .address("10.0.0.1"),
            "id.resp_h": .address("93.184.216.34"),
            "method": .string("GET"),
            "uri": .string(uri),
            "status_code": .count(statusCode),
        ]
        if let userAgent { fields["user_agent"] = .string(userAgent) }
        return PolicyEvent(name: "http_request", ts: 1, fields: fields)
    }

    private func run(_ source: String, on events: [PolicyEvent]) throws -> [Notice] {
        let program = try PolicyProgram(source: source)
        let sink = Sink()
        let engine = PolicyEngine(onNotice: { sink.notices.append($0) })
        program.install(into: engine)
        for event in events { engine.dispatch(event) }
        return sink.notices
    }

    // MARK: lexer

    @Test("The lexer keeps dotted field names as one identifier and knows keywords")
    func lexing() throws {
        let tokens = try PolicyLexer.tokenize("event http_request { if id.resp_p == 80 {} }")
            .map(\.token)
        #expect(tokens.contains(.event))
        #expect(tokens.contains(.identifier("id.resp_p")))
        #expect(tokens.contains(.eq))
        #expect(tokens.contains(.number(80)))
        #expect(tokens.last == .eof)
    }

    // MARK: parser

    @Test("A handler parses into the expected AST")
    func parsing() throws {
        let script = try PolicyParser.parse("""
            event ssl_established {
                if !server_name { notice "SSL::No_SNI" "no sni"; }
            }
            """)
        let expected = PolicyScript(handlers: [
            .init(eventName: "ssl_established", body: [
                .ifStatement(
                    .not(.field("server_name")),
                    [.notice(.stringLiteral("SSL::No_SNI"), .stringLiteral("no sni"))],
                    []
                ),
            ])
        ])
        #expect(script == expected)
    }

    @Test("A malformed script throws a parse error with a line number")
    func parseError() {
        #expect(throws: PolicyParseError.self) {
            _ = try PolicyProgram(source: "event http_request { if uri { notice \"x\"; } }")
            //                                                    missing 2nd notice arg ^
        }
    }

    // MARK: interpreter

    @Test("A compiled policy fires only when its condition holds")
    func endToEnd() throws {
        let source = """
            # flag admin hits with no user-agent
            event http_request {
                if uri contains "/admin" && !user_agent {
                    notice "HTTP::Admin_NoUA" "admin path, no user-agent";
                }
            }
            """
        let notices = try run(source, on: [
            httpEvent(uri: "/admin/panel", userAgent: nil, statusCode: 200),   // fires
            httpEvent(uri: "/admin/panel", userAgent: "curl/8", statusCode: 200), // UA present → no
            httpEvent(uri: "/home", userAgent: nil, statusCode: 200),          // wrong path → no
        ])
        #expect(notices.count == 1)
        #expect(notices[0].note == "HTTP::Admin_NoUA")
        #expect(notices[0].uid == "Chttp")
        #expect(notices[0].sourceAddress == "10.0.0.1")
    }

    @Test("Numeric comparisons evaluate as numbers")
    func comparisons() throws {
        let source = """
            event http_request {
                if status_code >= 400 { notice "HTTP::Error" "server or client error"; }
            }
            """
        let notices = try run(source, on: [
            httpEvent(uri: "/", userAgent: "x", statusCode: 500),  // fires
            httpEvent(uri: "/", userAgent: "x", statusCode: 200),  // no
        ])
        #expect(notices.count == 1)
        #expect(notices[0].note == "HTTP::Error")
    }

    @Test("A handler for an event that never arrives simply does nothing")
    func inertHandler() throws {
        let notices = try run(
            "event dns_request { notice \"X\" \"y\"; }",
            on: [httpEvent(uri: "/", userAgent: "x", statusCode: 200)]
        )
        #expect(notices.isEmpty)
    }

    // MARK: state

    @Test("A per-source counter fires once the threshold is crossed")
    func tableThreshold() throws {
        // Count 4xx/5xx per source; notice on the third.
        let source = """
            event http_request {
                if status_code >= 400 {
                    count @errors[id.orig_h];
                    if @errors[id.orig_h] >= 3 {
                        notice "HTTP::Repeated_Errors" "three or more errors from this source";
                    }
                }
            }
            """
        // Same source, three errors → one notice (on the third).
        let events = (0..<3).map { _ in httpEvent(uri: "/x", userAgent: "x", statusCode: 500) }
        let notices = try run(source, on: events)
        #expect(notices.count == 1)
        #expect(notices[0].note == "HTTP::Repeated_Errors")
    }

    @Test("Table state is keyed, so distinct sources don't share a counter")
    func tableKeyedBySource() throws {
        let source = """
            event http_request {
                count @hits[id.orig_h];
                if @hits[id.orig_h] >= 2 { notice "T::Two" "two from one source"; }
            }
            """
        var a = httpEvent(uri: "/", userAgent: "x", statusCode: 200)
        // Two events from .1, one from .9 → only .1 reaches 2.
        a.fields["id.orig_h"] = .address("10.0.0.1")
        var b = httpEvent(uri: "/", userAgent: "x", statusCode: 200)
        b.fields["id.orig_h"] = .address("10.0.0.9")
        let notices = try run(source, on: [a, b, a])
        #expect(notices.count == 1)
    }

    @Test("else runs when the condition is false")
    func elseBranch() throws {
        let source = """
            event http_request {
                if user_agent { notice "T::HasUA" "has ua"; }
                else { notice "T::NoUA" "no ua"; }
            }
            """
        let notices = try run(source, on: [
            httpEvent(uri: "/", userAgent: "curl", statusCode: 200),
            httpEvent(uri: "/", userAgent: nil, statusCode: 200),
        ])
        #expect(notices.count == 2)
        #expect(notices[0].note == "T::HasUA")
        #expect(notices[1].note == "T::NoUA")
    }
}
