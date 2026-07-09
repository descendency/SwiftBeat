import Foundation
import Testing
@testable import SwiftBeatCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Phase 30: the files framework — hashing, MIME sniffing, files.log.
@Suite("Files framework")
struct FilesTests {
    private let id = TCPConnectionID(
        client: Endpoint(address: "10.0.0.2", port: 49152),
        server: Endpoint(address: "93.184.216.34", port: 80)
    )

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [TransactionEvent] {
        var analyzer = HTTPConnectionAnalyzer(connection: id)
        var events: [TransactionEvent] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    @Test("MIME sniffing recognizes common magic numbers")
    func mimeSniff() {
        #expect(MIMESniffer.sniff([0x89, 0x50, 0x4E, 0x47]) == "image/png")
        #expect(MIMESniffer.sniff([0xFF, 0xD8, 0xFF, 0xE0]) == "image/jpeg")
        #expect(MIMESniffer.sniff([0x25, 0x50, 0x44, 0x46]) == "application/pdf")
        #expect(MIMESniffer.sniff([0x4D, 0x5A, 0x90, 0x00]) == "application/x-dosexec")
        #expect(MIMESniffer.sniff(Array("hello world".utf8)) == "text/plain")
        #expect(MIMESniffer.sniff([0x00, 0x01, 0xFE]) == nil)
    }

    @Test("An HTTP response body is hashed and typed on the transaction")
    func responseFileHashed() throws {
        let body = "%PDF-1.4 fake pdf body contents"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        let events = run([
            (.data(.clientToServer, Data("GET /doc.pdf HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events.count == 1)
        let file = try #require(events[0].file)

        // Hashes match a direct digest of the body — proving the full
        // body was hashed, not the inspect-limited buffer.
        let expectedSHA = SHA256.hash(data: Data(body.utf8))
            .map { String(format: "%02x", $0) }.joined()
        #expect(file.sha256 == expectedSHA)
        #expect(file.totalBytes == body.utf8.count)
        #expect(file.mimeType == "application/pdf")
        #expect(file.source == "HTTP")
        #expect(file.fuid.hasPrefix("F"))
    }

    @Test("The full body is hashed even past the 4 KiB inspect limit")
    func hashesBeyondInspectLimit() throws {
        // 10 KiB body: the detection buffer caps at 4 KiB, but the hash
        // must cover all 10 KiB.
        let body = String(repeating: "A", count: 10_240)
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 10240\r\n\r\n\(body)"
        let events = run([
            (.data(.clientToServer, Data("GET /big HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        let file = try #require(events[0].file)
        #expect(file.totalBytes == 10_240)
        let expectedSHA = SHA256.hash(data: Data(body.utf8))
            .map { String(format: "%02x", $0) }.joined()
        #expect(file.sha256 == expectedSHA)
        // The detection buffer stayed bounded.
        #expect(events[0].inspectionFields[.httpResponseBody]?.count == 4096)
    }

    @Test("A chunked response body is dechunked before hashing")
    func chunkedHashed() throws {
        let response = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, Data("GET /p HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        let file = try #require(events[0].file)
        let expectedSHA = SHA256.hash(data: Data("Wikipedia".utf8))
            .map { String(format: "%02x", $0) }.joined()
        #expect(file.sha256 == expectedSHA)
        #expect(file.totalBytes == 9)
    }

    @Test("A bodiless response carries no file")
    func noBodyNoFile() {
        let response = "HTTP/1.1 204 No Content\r\n\r\n"
        let events = run([
            (.data(.clientToServer, Data("GET / HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events[0].file == nil)
    }

    @Test("files.log record maps the file fields")
    func filesLogRecord() throws {
        var event = TransactionEvent(
            type: "http", transport: "tcp",
            client: Endpoint(address: "10.0.0.2", port: 50000),
            server: Endpoint(address: "1.2.3.4", port: 80),
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "GET /x", response: "200 OK", bytesOut: 0, bytesIn: 0, uid: "CFILE"
        )
        event.file = FileInfo(
            fuid: "FabcABC", source: "HTTP", mimeType: "image/png",
            totalBytes: 1234, md5: "deadbeef", sha256: "cafe1234"
        )
        let record = try #require(FilesLogRecord(event: event, date: Date(timeIntervalSince1970: 100)))
        #expect(record.fuid == "FabcABC")
        #expect(record.uid == "CFILE")
        #expect(record.mimeType == "image/png")
        #expect(record.sha256 == "cafe1234")

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = FilesLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
    }
}
