import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// `--layout zeek`: the columns and values of Zeek 9.
@Suite("Zeek layout")
struct ZeekLayoutTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000)
    private let server = FlowEndpoint(address: IPAddress("198.51.100.7")!, port: 80)
    private let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 100), offset: .zero)

    private func transaction(
        _ type: String, _ buffers: [TransactionField: String] = [:], status: Transaction.Status = .ok,
        query: String? = nil, response: String? = nil, latency: Duration? = nil
    ) -> Transaction {
        Transaction(
            type: type, transport: .tcp, client: client, server: server, start: .zero, latency: latency,
            status: status, query: query, response: response, bytesOut: 0, bytesIn: 0, uid: "C1",
            buffers: buffers.mapValues { Array($0.utf8) })
    }

    /// The columns of the first record by name, as in the file.
    private func columns(_ event: FlowEvent, _ layout: inout ZeekLayout) throws -> [String: String] {
        let row = try #require(layout.rows(for: event)?.first)
        let schema = try #require(ZeekLayout.schema(of: row.log))
        let values = row.line(schema).split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        #expect(values.count == schema.columns.count)
        #expect(Set(row.values.keys).isSubset(of: schema.columns.map(\.name)))
        return Dictionary(uniqueKeysWithValues: zip(schema.columns.map(\.name), values))
    }

    @Test("conn.log knows who is local, and leaves out what one packet does not tell")
    func connection() throws {
        func flow(packets: Int) -> SwiftFlowCore.Flow {
            SwiftFlowCore.Flow(
                start: Date(timeIntervalSince1970: 100), uid: "C1", originator: client, responder: server,
                transport: .tcp, service: "ldap,ssl", duration: 0.5, originatorBytes: 7, responderBytes: 0,
                originatorPackets: packets, responderPackets: 0, originatorIPBytes: 40, responderIPBytes: 0,
                state: .attempted, history: "S", communityID: nil)
        }
        var layout = ZeekLayout()
        let two = try columns(.flow(flow(packets: 2)), &layout)
        #expect(two["service"] == "ldap_tcp,ssl" && two["duration"] == "0.500000" && two["orig_bytes"] == "7")
        #expect(two["local_orig"] == "T" && two["local_resp"] == "F" && two["ip_proto"] == "6")
        #expect(two["tunnel_parents"] == "-")
        let one = try columns(.flow(flow(packets: 1)), &layout)
        #expect(one["duration"] == "-" && one["orig_bytes"] == "-" && one["orig_pkts"] == "1")

        var wider = ZeekLayout(localNetworks: try #require(LocalNetworks(["198.51.100.0/24"])))
        #expect(try columns(.flow(flow(packets: 2)), &wider)["local_resp"] == "T")
        #expect(LocalNetworks(["198.51.100.0/33"]) == nil && LocalNetworks(["example"]) == nil)
    }

    @Test("http.log counts requests and hides passwords")
    func http() throws {
        var layout = ZeekLayout()
        let request = transaction(
            "http",
            [
                .httpMethod: "GET", .httpUri: "/a%20b", .httpStatus: "404", .httpVersion: "HTTP/1.0",
                .httpHeader: "Host: x\r\nVia: 1.1 proxy\r\nAuthorization: Basic dXNlcjpzZWNyZXQ=\r\n\r\n",
            ], response: "404 Not Found")
        let first = try columns(.transaction(request, time), &layout)
        #expect(first["uri"] == "/a b" && first["version"] == "1.0" && first["trans_depth"] == "1")
        #expect(first["status_code"] == "404" && first["status_msg"] == "Not Found" && first["tags"] == "(empty)")
        #expect(first["username"] == "user" && first["password"] == "<hidden>")
        #expect(first["proxied"] == "VIA -> 1.1 proxy")
        #expect(try columns(.transaction(request, time), &layout)["trans_depth"] == "2")
    }

    @Test("dns.log has the numbers of the header")
    func dns() throws {
        var event = transaction(
            "dns", [.dnsQuery: "WWW.Example.com"], query: "A WWW.Example.com", response: "NOERROR, 2 answer(s)",
            latency: .milliseconds(2))
        var signature = DNSAnswer(name: "www.example.com", typeName: "RRSIG", rdata: "23 bytes", ttl: 60)
        signature.bytes = [0, 1] + [UInt8](repeating: 0, count: 16) + [3] + Array("Org".utf8) + [0]
        event.dnsAnswers = [DNSAnswer(name: "www.example.com", typeName: "A", rdata: "1.2.3.4", ttl: 60), signature]
        event.dnsHeader = DNSHeader(
            id: 7, opcode: 0, queryType: 1, queryClass: 1, responseCode: 0, isRecursionDesired: true, recordCount: 2)
        var layout = ZeekLayout()
        let row = try columns(.transaction(event, time), &layout)
        #expect(row["query"] == "www.example.com" && row["trans_id"] == "7" && row["rtt"] == "0.002000")
        #expect(row["qclass_name"] == "C_INTERNET" && row["qtype_name"] == "A" && row["rcode_name"] == "NOERROR")
        #expect(row["RD"] == "T" && row["AA"] == "F" && row["opcode_name"] == "query" && row["rejected"] == "F")
        #expect(row["answers"] == "1.2.3.4,RRSIG 1 org" && row["TTLs"] == "60.000000,60.000000")
    }

    @Test("ssl.log says whether the handshake was completed")
    func tls() throws {
        var layout = ZeekLayout()
        let done = transaction("tls", [.tlsVersion: "TLS 1.2", .tlsHistory: "CsxknGIti"])
        let row = try columns(.transaction(done, time), &layout)
        #expect(row["version"] == "TLSv12" && row["established"] == "T" && row["ssl_history"] == "CsxknGIti")
        let half = transaction("tls", [.tlsVersion: "TLS 1.2", .tlsHistory: "Csxkn"])
        #expect(try columns(.transaction(half, time), &layout)["established"] == "F")
        #expect(ZeekLayout.tlsVersion("SSL 3.0") == "SSLv3" && ZeekLayout.tlsVersion("0x7F17") == "TLSv13-draft23")
    }

    @Test("a certificate is logged once a day")
    func certificates() throws {
        var event = transaction("tls", [.tlsVersion: "TLS 1.2"])
        event.certificates = [
            CertificateInfo(
                subject: "CN=a", issuer: "CN=b", serial: "0a", version: 3, notBeforeSeconds: 0, notAfterSeconds: 1,
                keyAlgorithm: "rsaEncryption", signatureAlgorithm: "sha256WithRSAEncryption", keyBits: 2048,
                sanDNS: ["a"], sha1: "11", sha256: "22", isCA: false, isSelfIssued: false)
        ]
        var layout = ZeekLayout()
        func logs(at seconds: Double) -> [String]? {
            let time = CaptureTime(wallClock: Date(timeIntervalSince1970: seconds), offset: .zero)
            return layout.rows(for: .transaction(event, time))?.map(\.log)
        }
        #expect(logs(at: 0) == ["ssl", "x509"] && logs(at: 80_000) == ["ssl"] && logs(at: 90_000) == ["ssl", "x509"])
    }

    @Test("files have the lines that zeek-cut reads")
    func files() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("zeek-layout-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        let logs = try LogSet(directory: folder.path, layout: .zeek)
        logs.handle(.transaction(transaction("ssh"), time))
        logs.handle(.transaction(transaction("coap"), time))
        logs.close()
        let ssh = try String(contentsOf: folder.appendingPathComponent("ssh.log"), encoding: .utf8)
            .split(separator: "\n").map(String.init)
        #expect(ssh[0] == "#separator \\x09" && ssh[4] == "#path\tssh")
        #expect(ssh[6].hasPrefix("#fields\tts\tuid\tid.orig_h") && ssh[7].hasPrefix("#types\ttime\tstring\taddr"))
        #expect(ssh.count == 10 && ssh[8].hasPrefix("100.000000\tC1\t10.0.0.1\t44000") && ssh[9].hasPrefix("#close\t"))
        // Zeek has no such log. It keeps the columns of SwiftBeat.
        let coap = try String(contentsOf: folder.appendingPathComponent("coap.log"), encoding: .utf8)
        #expect(coap.contains("#types\ttime\tstring\taddr\tport\taddr\tport\tinterval") && coap.contains("\tdetails\n"))
    }
}
