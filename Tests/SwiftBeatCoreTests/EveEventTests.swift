import Foundation
import Testing
@testable import SwiftBeatCore

/// Phase 27: EVE JSON event records (http/dns/tls/flow).
@Suite("EVE event records")
struct EveEventTests {
    private func object(_ record: EveEventRecord) throws -> [String: Any] {
        let data = try JSONEncoder().encode(record)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    @Test("An HTTP transaction becomes an http event record")
    func http() throws {
        var event = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50000),
            server: Endpoint(address: "93.184.216.34", port: 80),
            startSeconds: 0, durationMilliseconds: 12, status: .ok,
            query: "GET /a", response: "200 OK", bytesOut: 100, bytesIn: 200, uid: "CHTTP",
            inspectionFields: [
                .httpMethod: Array("GET".utf8),
                .httpUri: Array("/a".utf8),
                .httpHost: Array("example.com".utf8),
                .httpStatus: Array("200".utf8),
            ]
        )
        // SwiftFlow stamps the Community ID onto the transaction; EVE
        // carries it through.
        event.communityID = "1:Pswk8dA4RFH+7jmN7iIyTX7yKSs="
        let record = try #require(EveEventRecord(event: event, date: Date(timeIntervalSince1970: 1_700_000_000)))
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
        var event = TransactionEvent(
            type: "dns", transport: "udp",
            client: Endpoint(address: "10.0.0.2", port: 54321),
            server: Endpoint(address: "8.8.8.8", port: 53),
            startSeconds: 0, durationMilliseconds: 8, status: .ok,
            query: "A example.com", response: "NOERROR, 1 answer(s)",
            bytesOut: 30, bytesIn: 46, uid: "CDNS",
            inspectionFields: [.dnsQuery: Array("example.com".utf8)]
        )
        event.dnsAnswers = [DNSAnswerInfo(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)]

        let record = try #require(EveEventRecord(event: event, date: Date(timeIntervalSince1970: 1_700_000_000)))
        let dns = try object(record)["dns"] as! [String: Any]
        #expect(dns["rrname"] as? String == "example.com")
        #expect(dns["rrtype"] as? String == "A")
        #expect(dns["rcode"] as? String == "NOERROR")
        #expect(dns["answers"] as? [String] == ["93.184.216.34"])
    }

    @Test("A TLS transaction becomes a tls event record with JA3")
    func tls() throws {
        let event = TransactionEvent(
            type: "tls", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 51000),
            server: Endpoint(address: "93.184.216.34", port: 443),
            startSeconds: 0, durationMilliseconds: 20, status: .ok,
            query: "example.com", response: "TLS 1.3, TLS_AES_128_GCM_SHA256",
            bytesOut: 200, bytesIn: 2000, uid: "CTLS",
            inspectionFields: [
                .tlsSni: Array("example.com".utf8),
                .tlsVersion: Array("TLS 1.3".utf8),
                .tlsJa3: Array("deadbeef".utf8),
            ]
        )
        let record = try #require(EveEventRecord(event: event, date: Date(timeIntervalSince1970: 1_700_000_000)))
        let tls = try object(record)["tls"] as! [String: Any]
        #expect(tls["sni"] as? String == "example.com")
        #expect(tls["version"] as? String == "TLS 1.3")
        #expect((tls["ja3"] as! [String: Any])["hash"] as? String == "deadbeef")
    }

    @Test("A connection becomes a flow event record")
    func flow() throws {
        let record = ConnectionRecord(
            ts: 1_700_000_000, uid: "CFLOW",
            originatorAddress: "10.0.0.1", originatorPort: 44000,
            responderAddress: "93.184.216.34", responderPort: 443, proto: "tcp",
            service: "ssl", duration: 0.5, originatorBytes: 100, responderBytes: 500,
            connectionState: "SF", history: "ShADadFf",
            originatorPackets: 5, originatorIPBytes: 400,
            responderPackets: 4, responderIPBytes: 800
        )
        let obj = try object(EveEventRecord(connection: record))
        #expect(obj["event_type"] as? String == "flow")
        #expect(obj["app_proto"] == nil)  // flow records have no app_proto
        let flow = obj["flow"] as! [String: Any]
        #expect(flow["pkts_toserver"] as? Int == 5)
        #expect(flow["bytes_toclient"] as? Int == 800)
        #expect(flow["state"] as? String == "SF")
        #expect(flow["history"] as? String == "ShADadFf")
    }
}
