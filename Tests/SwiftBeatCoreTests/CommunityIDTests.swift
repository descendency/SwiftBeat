import Foundation
import Testing
@testable import SwiftBeatCore

/// Phase 32: Community ID flow hashing and the intel framework.
@Suite("Community ID")
struct CommunityIDTests {
    @Test("Matches the canonical v1 test vector")
    func canonicalVector() {
        // From the Community ID spec's TCP example.
        let id = CommunityID.compute(
            proto: 6,
            sourceAddress: "128.232.110.120", sourcePort: 34855,
            destinationAddress: "66.35.250.204", destinationPort: 80
        )
        #expect(id == "1:LQU9qZlK+B5F3KDmev6m5PMibrg=")
    }

    @Test("Both directions of a flow hash identically")
    func directionInvariant() {
        let forward = CommunityID.compute(
            proto: 17,
            sourceAddress: "10.0.0.2", sourcePort: 54321,
            destinationAddress: "8.8.8.8", destinationPort: 53
        )
        let reverse = CommunityID.compute(
            proto: 17,
            sourceAddress: "8.8.8.8", sourcePort: 53,
            destinationAddress: "10.0.0.2", destinationPort: 54321
        )
        #expect(forward == reverse)
        #expect(forward?.hasPrefix("1:") == true)
    }

    @Test("IPv6 addresses hash")
    func ipv6() {
        let id = CommunityID.compute(
            proto: 6,
            sourceAddress: "2001:db8::1", sourcePort: 5000,
            destinationAddress: "2001:db8::2", destinationPort: 443
        )
        #expect(id?.hasPrefix("1:") == true)
    }

    @Test("An unparseable address yields nil")
    func badAddress() {
        #expect(CommunityID.compute(
            proto: 6, sourceAddress: "not-an-ip", sourcePort: 1,
            destinationAddress: "1.2.3.4", destinationPort: 2
        ) == nil)
    }

    @Test("A conn.log record carries the Community ID")
    func connectionRecord() {
        var tracker = ConnectionTracker()
        let base = Date(timeIntervalSince1970: 1000)
        let key = FlowKey(
            transport: "tcp",
            between: Endpoint(address: "10.0.0.2", port: 50000),
            and: Endpoint(address: "1.2.3.4", port: 80)
        )
        _ = tracker.observe(ConnectionPacket(
            key: key,
            source: Endpoint(address: "10.0.0.2", port: 50000),
            destination: Endpoint(address: "1.2.3.4", port: 80),
            transport: "tcp", ipBytes: 60, payloadBytes: 0,
            syn: true, timestamp: base
        ))
        let record = tracker.flush().first
        #expect(record?.communityID?.hasPrefix("1:") == true)
    }
}

@Suite("Intel framework")
struct IntelTests {
    private func txDNS(query: String) -> TransactionEvent {
        TransactionEvent(
            type: "dns", transport: "udp",
            client: Endpoint(address: "10.0.0.2", port: 54321),
            server: Endpoint(address: "8.8.8.8", port: 53),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: query, response: "NOERROR, 0 answer(s)", bytesOut: 0, bytesIn: 0,
            uid: "Cdns", inspectionFields: [.dnsQuery: Array(query.utf8)]
        )
    }

    @Test("Intel feed parses indicators by type")
    func parsing() {
        let store = IntelStore.parse(text: """
            #fields\tindicator\tindicator_type\tmeta.source
            evil.example\tIntel::DOMAIN\tThreatFeed
            203.0.113.66\tIntel::ADDR\tThreatFeed
            e7d705a3286e19ea42f587b344ee6865\tIntel::JA3\tJA3Feed
            """)
        #expect(store.count == 3)
        #expect(store.match("evil.example", kind: .domain)?.source == "ThreatFeed")
        #expect(store.match("EVIL.EXAMPLE", kind: .domain) != nil)   // case-insensitive
        #expect(store.match("good.example", kind: .domain) == nil)
        #expect(store.match("203.0.113.66", kind: .address) != nil)
    }

    @Test("A DNS query to a listed domain raises an Intel::Match notice")
    func dnsHit() {
        let store = IntelStore.parse(text: "evil.example\tIntel::DOMAIN\tThreatFeed")
        let notices = store.notices(for: .transaction(txDNS(query: "evil.example"), Date(timeIntervalSince1970: 10)))
        #expect(notices.count == 1)
        let notice = notices[0]
        #expect(notice.note == "Intel::Match")
        #expect(notice.message.contains("evil.example"))
        #expect(notice.message.contains("ThreatFeed"))
        #expect(notice.uid == "Cdns")
    }

    @Test("A clean query raises nothing")
    func noHit() {
        let store = IntelStore.parse(text: "evil.example\tIntel::DOMAIN")
        #expect(store.notices(for: .transaction(txDNS(query: "good.example"), Date())).isEmpty)
    }

    @Test("A downloaded file hash on the intel list is flagged")
    func fileHashHit() {
        let store = IntelStore.parse(text: "deadbeefcafe\tIntel::FILE_SHA256\tMalwareDB")
        var event = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50000),
            server: Endpoint(address: "1.2.3.4", port: 80),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "GET /x", response: "200 OK", bytesOut: 0, bytesIn: 0, uid: "Chttp"
        )
        event.file = FileInfo(
            fuid: "F1", source: "HTTP", mimeType: nil,
            totalBytes: 10, md5: "aaaa", sha256: "deadbeefcafe"
        )
        let notices = store.notices(for: .transaction(event, Date()))
        #expect(notices.contains { $0.message.contains("deadbeefcafe") })
    }
}
