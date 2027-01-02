import SwiftFlowCore
import SwiftBeatZeek
import SwiftBeatEVE
import Foundation
import Testing
@testable import SwiftBeatCore

/// Phase 27: EVE JSON event records (http/dns/tls/flow).
@Suite("EVE event records")
struct EveEventTests {
    private func object(_ record: EveRecord) throws -> [String: Any] {
        let data = try JSONEncoder().encode(record)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    @Test("An HTTP transaction becomes an http event record")
    func http() throws {
        var event = Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 50000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80),
            start: .zero, latency: .milliseconds(12), status: .ok,
            query: "GET /a", response: "200 OK", bytesOut: 100, bytesIn: 200, uid: "CHTTP",
            buffers: [
                .httpMethod: Array("GET".utf8),
                .httpUri: Array("/a".utf8),
                .httpHost: Array("example.com".utf8),
                .httpStatus: Array("200".utf8),
            ]
        )
        // SwiftFlow stamps the Community ID onto the transaction; EVE
        // carries it through.
        event.communityID = "1:Pswk8dA4RFH+7jmN7iIyTX7yKSs="
        let record = try #require(EveRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .zero)))
        let obj = try object(record)
        #expect(obj["event_type"] as? String == "http")
        #expect(obj["app_proto"] as? String == "http")
        #expect(obj["src_ip"] as? String == "10.0.0.2")
        #expect(obj["dest_port"] as? Int == 80)
        #expect(obj["proto"] as? String == "TCP")
        // community_id is carried from the transaction (v1 flow hash).
        #expect((obj["community_id"] as? String)?.hasPrefix("1:") == true)
        let http = obj["http"] as! [String: Any]
        #expect(http["hostname"] as? String == "example.com")
        #expect(http["url"] as? String == "/a")
        #expect(http["http_method"] as? String == "GET")
        #expect(http["status"] as? Int == 200)
    }

    @Test("A DNS transaction becomes a dns event record with answers")
    func dns() throws {
        var event = Transaction(
            type: "dns", transport: .udp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 54321),
            server: FlowEndpoint(address: IPAddress("8.8.8.8")!, port: 53),
            start: .zero, latency: .milliseconds(8), status: .ok,
            query: "A example.com", response: "NOERROR, 1 answer(s)",
            bytesOut: 30, bytesIn: 46, uid: "CDNS",
            buffers: [.dnsQuery: Array("example.com".utf8)]
        )
        event.dnsAnswers = [DNSAnswer(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)]

        let record = try #require(EveRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .zero)))
        let dns = try object(record)["dns"] as! [String: Any]
        #expect(dns["rrname"] as? String == "example.com")
        #expect(dns["rrtype"] as? String == "A")
        #expect(dns["rcode"] as? String == "NOERROR")
        #expect(dns["answers"] as? [String] == ["93.184.216.34"])
    }

    @Test("A TLS transaction becomes a tls event record with JA3")
    func tls() throws {
        let event = Transaction(
            type: "tls", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443),
            start: .zero, latency: .milliseconds(20), status: .ok,
            query: "example.com", response: "TLS 1.3, TLS_AES_128_GCM_SHA256",
            bytesOut: 200, bytesIn: 2000, uid: "CTLS",
            buffers: [
                .tlsSni: Array("example.com".utf8),
                .tlsVersion: Array("TLS 1.3".utf8),
                .tlsJa3: Array("deadbeef".utf8),
            ]
        )
        let record = try #require(EveRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .zero)))
        let tls = try object(record)["tls"] as! [String: Any]
        #expect(tls["sni"] as? String == "example.com")
        #expect(tls["version"] as? String == "TLS 1.3")
        #expect((tls["ja3"] as! [String: Any])["hash"] as? String == "deadbeef")
    }

    @Test("A connection becomes a flow event record")
    func flow() throws {
        let record = SwiftFlowCore.Flow(
            start: Date(timeIntervalSince1970: 1_700_000_000), uid: "CFLOW",
            originator: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000),
            responder: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443),
            transport: .tcp, service: "ssl", duration: 0.5, originatorBytes: 100, responderBytes: 500,
            originatorPackets: 5, responderPackets: 4, originatorIPBytes: 400, responderIPBytes: 800,
            state: .finished, history: "ShADadFf", communityID: nil
        )
        let obj = try object(EveRecord(flow: record))
        #expect(obj["event_type"] as? String == "flow")
        #expect(obj["app_proto"] as? String == "tls")
        let flow = obj["flow"] as! [String: Any]
        #expect(flow["pkts_toserver"] as? Int == 5)
        #expect(flow["bytes_toclient"] as? Int == 800)
        #expect(flow["state"] as? String == "SF")
        #expect(flow["history"] as? String == "ShADadFf")
    }
}
