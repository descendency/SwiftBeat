import SwiftFlowCore
import SwiftBeatZeek
import SwiftBeatEVE
import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("Protocol logs")
struct ProtocolLogTests {
    private func httpEvent() -> Transaction {
        Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80),
            start: .zero, latency: .milliseconds(12.5), status: .ok,
            query: "GET /index.html", response: "200 OK",
            bytesOut: 100, bytesIn: 500, uid: "Chttp",
            buffers: [
                .httpMethod: Array("GET".utf8),
                .httpUri: Array("/index.html".utf8),
                .httpHost: Array("example.com".utf8),
                .httpUserAgent: Array("curl/8".utf8),
                .httpStatus: Array("200".utf8),
            ]
        )
    }

    private func dnsEvent() -> Transaction {
        Transaction(
            type: "dns", transport: .udp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 54321),
            server: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 53),
            start: .zero, latency: nil, status: .ok,
            query: "example.com", response: nil,
            bytesOut: 71, bytesIn: 0, uid: "Cdns",
            buffers: [.dnsQuery: Array("example.com".utf8)]
        )
    }

    private func tlsEvent() -> Transaction {
        Transaction(
            type: "tls", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 50000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443),
            start: .zero, latency: nil, status: .ok,
            query: "example.com", response: "TLS 1.3, TLS_AES_128_GCM_SHA256",
            bytesOut: 200, bytesIn: 2000, uid: "Cssl",
            buffers: [.tlsSni: Array("example.com".utf8)]
        )
    }

    private func sampleConnection() -> SwiftFlowCore.Flow {
        SwiftFlowCore.Flow(
            start: Date(timeIntervalSince1970: 100), uid: "Cconn",
            originator: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000),
            responder: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443),
            transport: .tcp, service: "ssl", duration: 0.5, originatorBytes: 100, responderBytes: 500,
            originatorPackets: 5, responderPackets: 4, originatorIPBytes: 400, responderIPBytes: 800,
            state: .finished, history: "ShADadFf", communityID: nil
        )
    }

    @Test("HTTP record maps analyzer buffers to Zeek columns")
    func httpRecord() throws {
        let record = try #require(HTTPLogRecord(transaction: httpEvent(), time: CaptureTime(wallClock: Date(timeIntervalSince1970: 1000), offset: .zero)))
        #expect(record.method == "GET")
        #expect(record.uri == "/index.html")
        #expect(record.host == "example.com")
        #expect(record.userAgent == "curl/8")
        #expect(record.statusCode == 200)
        #expect(record.uid == "Chttp")
        #expect(abs((record.duration ?? 0) - 0.0125) < 1e-9)

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = HTTPLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)

        let data = try JSONEncoder().encode(record)
        let object = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        #expect(object["id.orig_h"] as? String == "10.0.0.1")
        #expect(object["user_agent"] as? String == "curl/8")
        #expect(object["status_code"] as? Int == 200)
        #expect(object["uid"] as? String == "Chttp")
    }

    @Test("SSL record splits the negotiated handshake and keeps the SNI")
    func sslRecord() throws {
        let record = try #require(SSLLogRecord(transaction: tlsEvent(), time: CaptureTime(wallClock: Date(timeIntervalSince1970: 3000), offset: .zero)))
        #expect(record.serverName == "example.com")
        #expect(record.version == "TLS 1.3")
        #expect(record.cipher == "TLS_AES_128_GCM_SHA256")
        #expect(record.uid == "Cssl")
    }

    @Test("SSL record carries JA3, JA3S, and the negotiated ALPN")
    func sslFingerprints() throws {
        var event = tlsEvent()
        event.buffers[.tlsJa3] = Array("771aabbccddeeff00112233445566778".utf8)
        event.buffers[.tlsJa3s] = Array("8877665544332211ffeeddccbbaa1177".utf8)
        event.buffers[.tlsAlpn] = Array("h2".utf8)
        event.buffers[.tlsVersion] = Array("TLS 1.3".utf8)
        event.buffers[.tlsCipher] = Array("TLS_AES_128_GCM_SHA256".utf8)

        let record = try #require(SSLLogRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 3000), offset: .zero)))
        #expect(record.ja3 == "771aabbccddeeff00112233445566778")
        #expect(record.ja3s == "8877665544332211ffeeddccbbaa1177")
        #expect(record.nextProtocol == "h2")
        #expect(record.version == "TLS 1.3")

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = SSLLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
    }

    @Test("DNS record is query-level with proto and uid")
    func dnsRecord() throws {
        let record = try #require(DNSLogRecord(transaction: dnsEvent(), time: CaptureTime(wallClock: Date(timeIntervalSince1970: 2000), offset: .zero)))
        #expect(record.query == "example.com")
        #expect(record.proto == "udp")
        #expect(record.uid == "Cdns")
    }

    @Test("DNS record parses qtype, rcode, and answers from a paired transaction")
    func dnsEnriched() throws {
        var event = Transaction(
            type: "dns", transport: .udp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 54321),
            server: FlowEndpoint(address: IPAddress("8.8.8.8")!, port: 53),
            start: .zero, latency: .milliseconds(12), status: .ok,
            query: "A example.com", response: "NOERROR, 1 answer(s)",
            bytesOut: 71, bytesIn: 87, uid: "Cdns",
            buffers: [.dnsQuery: Array("example.com".utf8)]
        )
        event.dnsAnswers = [
            DNSAnswer(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)
        ]
        let record = try #require(DNSLogRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 2000), offset: .zero)))
        #expect(record.query == "example.com")   // raw name from the detection buffer
        #expect(record.queryType == "A")
        #expect(record.responseCode == "NOERROR")
        #expect(record.answers == ["93.184.216.34"])  // Zeek-style rdata vector
        #expect(record.ttls == [60])

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = DNSLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
    }

    @Test("DNS summary parsing pulls fields from the analyzer's strings")
    func dnsFieldParsing() {
        #expect(DNSFields.queryType(fromQuerySummary: "AAAA example.com") == "AAAA")
        #expect(DNSFields.queryType(fromQuerySummary: "example.com") == nil)
        #expect(DNSFields.responseCode(fromResponseSummary: "NXDOMAIN, 0 answer(s)") == "NXDOMAIN")
        #expect(DNSFields.answerCount(fromResponseSummary: "NOERROR, 3 answer(s)") == 3)
        #expect(DNSFields.answerCount(fromResponseSummary: nil) == nil)
    }

    @Test("A record builder rejects the wrong transaction type")
    func typeGuard() {
        #expect(HTTPLogRecord(transaction: dnsEvent(), time: CaptureTime(wallClock: Date(), offset: .zero)) == nil)
        #expect(SSLLogRecord(transaction: httpEvent(), time: CaptureTime(wallClock: Date(), offset: .zero)) == nil)
        #expect(DNSLogRecord(transaction: tlsEvent(), time: CaptureTime(wallClock: Date(), offset: .zero)) == nil)
    }

    @Test("LogSet writes one typed TSV file per protocol seen, each carrying the uid")
    func logSetTSV() throws {
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let logs = LogSet(directory: directory, format: .tsv)
        logs.handle(.flow(sampleConnection()))
        logs.handle(.transaction(httpEvent(), CaptureTime(wallClock: Date(timeIntervalSince1970: 1000), offset: .zero)))
        logs.close()

        #expect(logs.totals.conn == 1)
        #expect(logs.totals.http == 1)

        let http = try String(contentsOfFile: directory + "/http.log", encoding: .utf8)
        #expect(http.contains("id.orig_h"))   // header line
        #expect(http.contains("GET"))
        #expect(http.contains("Chttp"))        // uid threaded through

        let conn = try String(contentsOfFile: directory + "/conn.log", encoding: .utf8)
        #expect(conn.contains("Cconn"))

        // Protocols with no traffic leave no file.
        #expect(!FileManager.default.fileExists(atPath: directory + "/dns.log"))
        #expect(!FileManager.default.fileExists(atPath: directory + "/ssl.log"))
    }

    @Test("JSON format uses Zeek field names and omits the TSV header")
    func logSetJSON() throws {
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let logs = LogSet(directory: directory, format: .json)
        logs.handle(.transaction(tlsEvent(), CaptureTime(wallClock: Date(timeIntervalSince1970: 3000), offset: .zero)))
        logs.close()

        let ssl = try String(contentsOfFile: directory + "/ssl.log", encoding: .utf8)
        #expect(ssl.contains("\"server_name\":\"example.com\""))
        #expect(!ssl.contains("id.orig_h\t"))  // no TSV header
    }

    @Test("TSV log lines escape tabs and newlines to prevent log injection")
    func tsvEscapesDelimiters() throws {
        var event = httpEvent()
        event.buffers[.httpUri] = Array("/path\twith\ttab\ninjected".utf8)
        event.buffers[.httpUserAgent] = Array("bad\r\nagent".utf8)
        let record = try #require(HTTPLogRecord(transaction: event, time: CaptureTime(wallClock: Date(timeIntervalSince1970: 1000), offset: .zero)))
        let line = record.logLine
        #expect(!line.contains("\n"))
        #expect(!line.contains("\r"))
        let columns = line.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = HTTPLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
        #expect(line.contains("\\x09"))
        #expect(line.contains("\\x0a"))
        #expect(line.contains("\\x0d"))
    }
}
