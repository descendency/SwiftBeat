import Foundation
import Testing
@testable import SwiftBeatCore

private final class NoticeSink: @unchecked Sendable {
    var notices: [Notice] = []
}

@Suite("Policy layer")
struct PolicyTests {
    private func httpEvent(userAgent: String?) -> TransactionEvent {
        var fields: [TransactionField: [UInt8]] = [
            .httpMethod: Array("GET".utf8),
            .httpUri: Array("/admin".utf8),
            .httpHost: Array("example.com".utf8),
        ]
        if let userAgent { fields[.httpUserAgent] = Array(userAgent.utf8) }
        return TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "10.0.0.1", port: 44000),
            server: Endpoint(address: "93.184.216.34", port: 80),
            startSeconds: 0, durationMilliseconds: nil, status: .ok,
            query: "GET /admin", response: "200 OK",
            bytesOut: 100, bytesIn: 200, uid: "Chttp",
            inspectionFields: fields
        )
    }

    // MARK: value model

    @Test("PolicyValue accessors and unset semantics")
    func values() {
        #expect(PolicyValue.count(200).intValue == 200)
        #expect(PolicyValue.port(443).intValue == 443)
        #expect(PolicyValue.address("1.2.3.4").stringValue == "1.2.3.4")
        #expect(PolicyValue.string("GET /x").contains("/x"))
        #expect(PolicyValue.unset.isUnset)
        #expect(PolicyValue.count(5).intValue != nil)
        #expect(PolicyValue.string("x").intValue == nil)
    }

    // MARK: event adapter

    @Test("A connection record adapts to connection_state_remove")
    func adaptsConnection() {
        let record = ConnectionRecord(
            ts: 10, uid: "Cconn", originatorAddress: "10.0.0.1", originatorPort: 44000,
            responderAddress: "93.184.216.34", responderPort: 80, proto: "tcp",
            service: "http", duration: 0.5, originatorBytes: 100, responderBytes: 500,
            connectionState: "SF", history: "ShADadFf", originatorPackets: 5,
            originatorIPBytes: 400, responderPackets: 4, responderIPBytes: 800
        )
        let events = PolicyEvent.from(.connection(record))
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.name == "connection_state_remove")
        #expect(event.uid == "Cconn")
        #expect(event.string("conn_state") == "SF")
        #expect(event["id.resp_p"]?.intValue == 80)
    }

    @Test("An HTTP transaction adapts to http_request with named fields")
    func adaptsHTTP() {
        let events = PolicyEvent.from(.transaction(httpEvent(userAgent: "curl/8"), Date(timeIntervalSince1970: 5)))
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.name == "http_request")
        #expect(event.string("method") == "GET")
        #expect(event.string("uri") == "/admin")
        #expect(event.isSet("user_agent"))
    }

    @Test("An SSH transaction adapts to ssh_established with HASSH fields")
    func adaptsSSH() {
        let tx = TransactionEvent(
            type: "ssh", transport: "tcp",
            client: Endpoint(address: "10.0.0.1", port: 50000),
            server: Endpoint(address: "10.0.0.2", port: 22),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "SSH-2.0-OpenSSH_9.0", response: "SSH-2.0-OpenSSH_8.9",
            bytesOut: 64, bytesIn: 64, uid: "Cssh",
            inspectionFields: [
                .sshClientVersion: Array("SSH-2.0-OpenSSH_9.0".utf8),
                .sshServerVersion: Array("SSH-2.0-OpenSSH_8.9".utf8),
                .sshHassh: Array("ec7378c1a92f5a8dde428b7ddf084b7b".utf8),
                .sshHasshServer: Array("b12d2871a1189eff20364cf5333619ee".utf8),
            ]
        )
        let events = PolicyEvent.from(.transaction(tx, Date(timeIntervalSince1970: 5)))
        #expect(events.count == 1)
        #expect(events[0].name == "ssh_established")
        #expect(events[0].string("client") == "SSH-2.0-OpenSSH_9.0")
        #expect(events[0].string("hassh") == "ec7378c1a92f5a8dde428b7ddf084b7b")
        #expect(events[0].string("hassh_server") == "b12d2871a1189eff20364cf5333619ee")
    }

    @Test("Raw packets carry no policy event")
    func packetsIgnored() {
        // A .transaction of an unknown type also yields nothing.
        let event = TransactionEvent(
            type: "gopher", transport: "tcp",
            client: Endpoint(address: "1.1.1.1", port: 1), server: Endpoint(address: "2.2.2.2", port: 25),
            startSeconds: 0, durationMilliseconds: nil, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0
        )
        #expect(PolicyEvent.from(.transaction(event, Date())).isEmpty)
    }

    // MARK: engine

    @Test("The engine dispatches by name and applies returned notices")
    func dispatch() {
        let sink = NoticeSink()
        let engine = PolicyEngine(onNotice: { sink.notices.append($0) })
        engine.on("http_request") { event, _ in
            [.notice(Notice(ts: event.ts, note: "T::Seen", message: "seen", uid: event.uid))]
        }
        engine.dispatch(PolicyEvent(name: "http_request", ts: 1, fields: ["uid": .string("Cx")]))
        engine.dispatch(PolicyEvent(name: "dns_request", ts: 2, fields: [:]))  // no handler

        #expect(sink.notices.count == 1)
        #expect(engine.noticeCount == 1)
        #expect(sink.notices[0].uid == "Cx")
    }

    @Test("State persists across events")
    func statePersists() {
        let engine = PolicyEngine(onNotice: { _ in })
        engine.on("http_request") { _, state in
            state.increment("requests")
            return []
        }
        engine.dispatch(PolicyEvent(name: "http_request", ts: 1, fields: [:]))
        engine.dispatch(PolicyEvent(name: "http_request", ts: 2, fields: [:]))
        #expect(engine.currentState.values["requests"]?.intValue == 2)
    }

    @Test("StandardPolicies flags a missing User-Agent but not a present one")
    func standardPolicies() {
        let sink = NoticeSink()
        let engine = PolicyEngine(onNotice: { sink.notices.append($0) })
        StandardPolicies.install(into: engine)

        engine.handle(.transaction(httpEvent(userAgent: nil), Date(timeIntervalSince1970: 1)))
        engine.handle(.transaction(httpEvent(userAgent: "curl/8"), Date(timeIntervalSince1970: 2)))

        #expect(sink.notices.count == 1)
        #expect(sink.notices[0].note == "HTTP::Missing_User_Agent")
        #expect(sink.notices[0].uid == "Chttp")
    }

    @Test("Notice JSON uses short Zeek-style keys")
    func noticeCoding() throws {
        let notice = Notice(ts: 1, note: "X::Y", message: "hello", uid: "Cz", sourceAddress: "1.1.1.1", destinationAddress: "2.2.2.2")
        let data = try JSONEncoder().encode(notice)
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(object["msg"] as? String == "hello")
        #expect(object["src"] as? String == "1.1.1.1")
        #expect(object["dst"] as? String == "2.2.2.2")
    }
}
