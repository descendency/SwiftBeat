import Foundation
import Testing

@testable import SwiftBeatCore

/// Phase 21: certificate chains on TLS events, `x509.log`, and the
/// certificate fields feeding `ssl.log` and policy.
@Suite("x509 certificates")
struct X509Tests {
    private let id = TCPConnectionID(
        client: Endpoint(address: "10.0.0.2", port: 51000),
        server: Endpoint(address: "93.184.216.34", port: 443)
    )

    /// A full TLS 1.2 handshake whose server flight carries the test
    /// certificate.
    private func handshakeEvent() throws -> TransactionEvent {
        var analyzer = TLSConnectionAnalyzer(connection: id)
        var events: [TransactionEvent] = []
        events += analyzer.handle(
            .data(.clientToServer, Data(TLSFixture.clientHello(serverName: "test.swiftpacket.example"))),
            at: .seconds(0)
        )
        events += analyzer.handle(
            .data(.serverToClient, Data(
                TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
                    + TLSFixture.certificateRecord()
            )),
            at: .seconds(0.02)
        )
        return try #require(events.first)
    }

    @Test("A TLS 1.2 handshake carries its certificate chain")
    func chainOnEvent() throws {
        let event = try handshakeEvent()
        #expect(event.status == .ok)
        #expect(event.certificates.count == 1)

        let leaf = try #require(event.certificates.first)
        #expect(leaf.subject.contains("CN=test.swiftpacket.example"))
        #expect(leaf.subject.contains("O=SwiftPacket Test"))
        #expect(leaf.serial == "fa237774616b2a38")
        #expect(leaf.isSelfIssued)
        #expect(leaf.isCA == true)
        #expect(leaf.keyBits == 2048)
        #expect(leaf.sanDNS.contains("test.swiftpacket.example"))
        // Valid 2026-07-08 … 2027-07-08.
        #expect(!leaf.isExpired(at: 1_790_000_000))  // 2026-09 — inside the window
        #expect(leaf.isExpired(at: 1_780_000_000))   // 2026-05 — not yet valid
        #expect(leaf.isExpired(at: 1_900_000_000))   // 2030 — long expired
    }

    @Test("The leaf certificate populates the tls.cert_* buffers")
    func certBuffers() throws {
        let event = try handshakeEvent()
        #expect(event.inspectionText(.tlsCertSubject)?.contains("CN=test.swiftpacket.example") == true)
        #expect(event.inspectionText(.tlsCertIssuer)?.contains("O=SwiftPacket Test") == true)
        #expect(event.inspectionText(.tlsCertSerial) == "fa237774616b2a38")
        // Colon-separated SHA-1, Suricata-style.
        let fingerprint = try #require(event.inspectionText(.tlsCertFingerprint))
        #expect(fingerprint.split(separator: ":").count == 20)
        #expect(fingerprint.allSatisfy { $0.isHexDigit || $0 == ":" })
    }

    @Test("x509.log gets one record per chain certificate")
    func logRecords() throws {
        var event = try handshakeEvent()
        event.uid = "Cx509"
        let records = X509LogRecord.records(event: event, date: Date(timeIntervalSince1970: 4000))

        #expect(records.count == 1)
        let record = try #require(records.first)
        #expect(record.uid == "Cx509")
        #expect(record.subject.contains("CN=test.swiftpacket.example"))
        #expect(record.serial == "fa237774616b2a38")
        #expect(record.keyAlgorithm == "rsaEncryption")
        #expect(record.signatureAlgorithm == "sha256WithRSAEncryption")
        #expect(record.keyLength == 2048)
        #expect(record.fingerprint.count == 40)  // plain-hex SHA-1

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = X509LogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
    }

    @Test("ssl.log picks up the leaf subject and issuer")
    func sslLogColumns() throws {
        let event = try handshakeEvent()
        let record = try #require(SSLLogRecord(event: event, date: Date(timeIntervalSince1970: 4000)))
        #expect(record.subject?.contains("CN=test.swiftpacket.example") == true)
        #expect(record.issuer?.contains("CN=test.swiftpacket.example") == true)
        #expect(record.version == "TLS 1.2")
    }

    @Test("ssl_established policy events see self-signed and expiry facts")
    func policyFields() throws {
        let event = try handshakeEvent()

        // Within the validity window (2026-09).
        let inside = PolicyEvent.from(
            .transaction(event, Date(timeIntervalSince1970: 1_790_000_000))
        ).first
        let insideEvent = try #require(inside)
        #expect(insideEvent.name == "ssl_established")
        #expect(insideEvent["self_signed"] == .bool(true))
        #expect(insideEvent["cert_expired"] == .bool(false))
        #expect(insideEvent.string("cert_subject")?.contains("CN=test.swiftpacket.example") == true)
        #expect(insideEvent["cert_chain_len"] == .count(1))

        // Long after notAfter (2030).
        let after = PolicyEvent.from(
            .transaction(event, Date(timeIntervalSince1970: 1_900_000_000))
        ).first
        #expect(try #require(after)["cert_expired"] == .bool(true))
    }

    @Test("A TLS 1.3 handshake has no cleartext certificates")
    func tls13NoCerts() {
        var analyzer = TLSConnectionAnalyzer(connection: id)
        var events: [TransactionEvent] = []
        events += analyzer.handle(
            .data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))),
            at: .seconds(0)
        )
        events += analyzer.handle(
            .data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0x1301, negotiatedVersion: 0x0304))),
            at: .seconds(0.01)
        )
        #expect(events.count == 1)
        #expect(events[0].certificates.isEmpty)
        #expect(events[0].inspectionFields[.tlsCertSubject] == nil)
    }
}
