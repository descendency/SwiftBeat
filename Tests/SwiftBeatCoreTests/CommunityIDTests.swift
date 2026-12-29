import Foundation
import Testing
@testable import SwiftBeatCore

/// Phase 32: Community ID flow hashing and the intel framework.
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

    @Test("HTTP host/URL, TLS JA3S, SSH HASSH, and trailing-dot domains match intel")
    func extendedIntelTypes() {
        let store = IntelStore.parse(text: """
            evil.example\tIntel::DOMAIN\tDomains
            evil.example/dropper.bin\tIntel::URL\tURLs
            99887766554433221100aabbccddeeff\tIntel::JA3\tJA3SFeed
            ec7378c1a92f5a8dde428b7ddf084b7b\tIntel::SOFTWARE\tHASSHFeed
            """)

        // Trailing dot in DNS query still matches normalized domain.
        let dnsNotices = store.notices(for: .transaction(txDNS(query: "evil.example."), Date()))
        #expect(dnsNotices.count == 1)

        // HTTP Host matches Intel::DOMAIN and Host+URI matches Intel::URL.
        let http = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50000),
            server: Endpoint(address: "1.2.3.4", port: 80),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "GET /dropper.bin", response: "200 OK", bytesOut: 0, bytesIn: 0,
            uid: "Chttp",
            inspectionFields: [
                .httpHost: Array("evil.example".utf8),
                .httpUri: Array("/dropper.bin".utf8),
            ]
        )
        let httpNotices = store.notices(for: .transaction(http, Date()))
        #expect(httpNotices.count == 2)

        // TLS JA3S matches fingerprint intel.
        let tls = TransactionEvent(
            type: "tls", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50001),
            server: Endpoint(address: "1.2.3.4", port: 443),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0, uid: "Ctls",
            inspectionFields: [.tlsJa3s: Array("99887766554433221100aabbccddeeff".utf8)]
        )
        #expect(store.notices(for: .transaction(tls, Date())).count == 1)

        // SSH HASSH matches Intel::SOFTWARE fingerprint intel.
        let ssh = TransactionEvent(
            type: "ssh", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50002),
            server: Endpoint(address: "1.2.3.4", port: 22),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0, uid: "Cssh",
            inspectionFields: [.sshHassh: Array("ec7378c1a92f5a8dde428b7ddf084b7b".utf8)]
        )
        #expect(store.notices(for: .transaction(ssh, Date())).count == 1)
    }
}
