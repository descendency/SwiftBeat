import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// `--layout zeek`: the columns and values of Zeek 9.
@Suite("Zeek layout")
struct ZeekLayoutTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000)
    private let server = FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)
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

        var wider = ZeekLayout(localNetworks: try #require(LocalNetworks(["93.184.216.0/24"])))
        #expect(try columns(.flow(flow(packets: 2)), &wider)["local_resp"] == "T")
        let standard = LocalNetworks.standard
        for local in ["169.254.1.1", "224.0.0.251", "255.255.255.255", "0.0.0.0", "203.0.113.9", "fe80::1", "2002:a01::1"] {
            #expect(standard.contains(try #require(IPAddress(local))), "\(local)")
        }
        for remote in ["169.253.1.1", "8.8.8.8", "2606:4700::1", "2002:808::1"] {
            #expect(!standard.contains(try #require(IPAddress(remote))), "\(remote)")
        }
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
        #expect(logs(at: 0) == ["ssl", "files", "x509"] && logs(at: 80_000) == ["ssl", "files"]
                && logs(at: 90_000) == ["ssl", "files", "x509"])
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

    @Test("files.log has the hashes, and who sent the file")
    func fileRecord() throws {
        var layout = ZeekLayout()
        let file = FileObject(
            fuid: "F1", source: "ftp-data", fromClient: false, mimeType: "text/plain", totalBytes: 10, md5: "aa",
            sha256: "cc", name: "a b.txt", missingBytes: 3, sha1: "bb")
        let event = FileEvent(file: file, uid: "C1", time: time, client: client, server: server, transport: .tcp)
        let row = try columns(.file(event), &layout)
        #expect(row["source"] == "FTP_DATA" && row["analyzers"] == "MD5,SHA1,SHA256" && row["filename"] == "a b.txt")
        #expect(row["seen_bytes"] == "7" && row["total_bytes"] == "10" && row["missing_bytes"] == "3")
        #expect(row["md5"] == "aa" && row["sha1"] == "bb" && row["sha256"] == "cc" && row["extracted"] == "-")
        // The server sent it, and only the client is local.
        #expect(row["is_orig"] == "F" && row["local_orig"] == "F" && row["id.orig_h"] == "10.0.0.1")
    }

    @Test("weird.log names the protocol")
    func weirdRecord() throws {
        var layout = ZeekLayout()
        let row = try columns(
            .weird(Weird(timestamp: Date(timeIntervalSince1970: 5), name: Weird.Name.badTCPChecksum, source: client, destination: server)),
            &layout)
        #expect(row["name"] == "bad_TCP_checksum" && row["source"] == "TCP" && row["id.resp_p"] == "80")
        #expect(row["notice"] == "F" && row["peer"] == "zeek" && row["addl"] == "-")
        let bare = try columns(.weird(Weird(timestamp: Date(timeIntervalSince1970: 5), name: "decode_failure")), &layout)
        #expect(bare["id.orig_h"] == "-" && bare["source"] == "-")
    }

    private func notice(at ts: Double, _ message: String = "m") -> Notice {
        Notice(
            ts: ts, note: "Test::Note", message: message, uid: "C1", sourceAddress: "10.0.0.1",
            destinationAddress: "93.184.216.34",
            connection: .init(
                originatorAddress: "10.0.0.1", originatorPort: 44000, responderAddress: "93.184.216.34",
                responderPort: 80, transport: "tcp"))
    }

    @Test("notice.log in Zeek's layout, where a repeated notice waits for an hour")
    func notices() throws {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("notice-\(UUID()).log").path
        defer { try? FileManager.default.removeItem(atPath: path) }
        let writer = NoticeWriter(path: path, layout: .zeek)
        for (ts, message) in [(0.0, "m"), (3599, "m"), (3599, "other"), (3600, "m")] { writer.write(notice(at: ts, message)) }
        writer.close()
        #expect(writer.written == 3 && writer.suppressed == 1)
        let lines = try String(contentsOfFile: path, encoding: .utf8).split(separator: "\n").map(String.init)
        #expect(lines[4] == "#path\tnotice" && lines.count == 12 && lines[11].hasPrefix("#close\t"))
        #expect(
            lines[8]
                == "0.000000\tC1\t10.0.0.1\t44000\t93.184.216.34\t80\t-\t-\t-\ttcp\tTest::Note\tm\t-\t10.0.0.1\t93.184.216.34\t80\t-\t-\tNotice::ACTION_LOG\t(empty)\t3600.000000\t-\t-\t-\t-\t-")
    }

    @Test("Other notices are not suppressed unless asked for, and the memory of them stays small")
    func suppression() {
        var none = NoticeSuppressor(seconds: 0)
        let first = none.permits(notice(at: 1))
        let second = none.permits(notice(at: 1))
        #expect(first && second)
        var some = NoticeSuppressor(seconds: 10)
        // Each comes twice, and what is over is forgotten.
        var wrong = 0
        for index in 0..<5000 {
            let same = notice(at: Double(index), "\(index)")
            if !some.permits(same) || some.permits(same) { wrong += 1 }
        }
        let isForgotten = some.permits(notice(at: 5000, "1"))
        #expect(wrong == 0 && isForgotten && some.suppressed == 5000)
    }
}
