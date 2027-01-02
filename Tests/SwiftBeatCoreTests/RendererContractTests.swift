import Foundation
import Testing
import SwiftFlowCore
@testable import SwiftBeatZeek
@testable import SwiftBeatEVE

@Suite("Renderer contracts")
struct RendererContractTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)
    )

    @Test("Renderers leave a missing MD5 unset")
    func missingMD5Rendering() throws {
        let file = FileObject(
            fuid: "Fabc", source: "HTTP", fromClient: false, mimeType: nil,
            totalBytes: 3, md5: "", sha256: "cafe")
        let event = FileEvent(
            file: file, uid: "C1", communityID: "1:seeded-stamp=",
            time: CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero),
            client: id.client, server: id.server, transport: .tcp)
        #expect(EveRecord(file: event).communityID == event.communityID)
        #expect(FilesLogRecord(event: event).logLine.hasSuffix("\t3\t-\tcafe\t-\t-"))
        let json = try JSONEncoder().encode(EveRecord(file: event))
        let object = try #require(JSONSerialization.jsonObject(with: json) as? [String: Any])
        let fileinfo = try #require(object["fileinfo"] as? [String: Any])
        #expect(fileinfo["md5"] == nil)
        #expect(fileinfo["sha256"] as? String == "cafe")
    }

    @Test("A file that was moved in part has no hash, and says what is missing")
    func partialFile() throws {
        var file = FileObject(
            fuid: "Fabc", source: "SMB", fromClient: false, mimeType: nil, totalBytes: 100, md5: "", sha256: "")
        file.name = "a.txt"
        file.missingBytes = 40
        let event = FileEvent(
            file: file, uid: "C1", communityID: "1:seeded-stamp=",
            time: CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero),
            client: id.client, server: id.server, transport: .tcp)
        #expect(FilesLogRecord(event: event).logLine.hasSuffix("\t100\t-\t-\ta.txt\t40"))
        #expect(FilesLogRecord.logHeader.hasSuffix("\tfilename\tmissing_bytes"))
        let line = try EveEventRenderer().jsonLine(for: EveRecord(file: event))
        // Suricata counts the bytes that it saw.
        #expect(line.contains("\"size\":60") && !line.contains("sha256"))
    }

    @Test("Zeek fields escape control characters and a literal dash")
    func zeekEscaping() {
        #expect(tsv("a\tb\u{1B}[0m\u{0}\\é") == "a\\x09b\\x1b[0m\\x00\\\\é")
        #expect(tsv("-") == "\\x2d")
        #expect(tsv(nil) == "-")
        #expect(tsv("a-b") == "a-b")
    }

    @Test("EVE prefers the stamped communityID over recomputing")
    func evePrefersStamp() throws {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80),
            start: .zero, latency: nil, status: .ok,
            query: "GET /", response: "200 OK", bytesOut: 0, bytesIn: 0)
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero)

        // Unstamped: EVE falls back to computing from the 5-tuple.
        let computed = try #require(EveRecord(transaction: transaction, time: time))
        #expect(computed.communityID?.hasPrefix("1:") == true)

        // Stamped (e.g. with a non-default seed): EVE uses it verbatim.
        transaction.communityID = "1:seeded-stamp="
        let stamped = try #require(EveRecord(transaction: transaction, time: time))
        #expect(stamped.communityID == "1:seeded-stamp=")
    }

    @Test("Renderers ignore the new event cases")
    func renderersIgnoreNewCases() throws {
        let flow = SwiftFlowCore.Flow(
            start: Date(timeIntervalSince1970: 0), uid: "Cx",
            originator: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            responder: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2),
            transport: .tcp, service: nil, duration: 0,
            originatorBytes: 0, responderBytes: 0,
            originatorPackets: 1, responderPackets: 0,
            originatorIPBytes: 0, responderIPBytes: 0,
            state: .attempted, history: "S", communityID: nil, ja4t: "client", ja4ts: "server")
        let line = try EveEventRenderer().jsonLine(for: EveRecord(flow: flow))
        #expect(line.contains(#""ja4t":"client""#))
        #expect(line.contains(#""ja4ts":"server""#))
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero)
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2))
        let events: [FlowEvent] = [
            .activeFlows([flow], time),
            .stream(.data(id, .clientToServer, Data("x".utf8)), time),
        ]
        let zeek = ZeekEventRenderer()
        let eve = EveEventRenderer()
        for event in events {
            #expect(zeek.lines(for: event).isEmpty)
            #expect(try eve.jsonLines(for: event).isEmpty)
        }
    }

    @Test("Protocol fingerprints survive native event rendering")
    func fingerprints() throws {
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero)
        let cases = [
            ("http", ["ja4h": "request"]),
            ("ssh", ["host_key_alg": "ssh-ed25519", "host_key_fingerprint": "SHA256:example"]),
            ("dtls", ["ja4x": "certificate"]),
            ("quic", ["ja4s": "q13", "cyu": "example", "cipher": "TLS_AES_256_GCM_SHA384",
                      "sni": "quic.example.com", "alpn": "h3"]),
        ]
        for (kind, fields) in cases {
            var tx = Transaction(
                type: kind, transport: kind == "dtls" || kind == "quic" ? .udp : .tcp,
                client: id.client, server: id.server, start: .zero, latency: nil,
                status: .ok, query: "", response: "", bytesOut: 10, bytesIn: 20)
            tx.buffers = [
                .httpJa4h: Array("request".utf8), .sshHostKeyAlgorithm: Array("ssh-ed25519".utf8),
                .sshHostKeyFingerprint: Array("SHA256:example".utf8),
                .tlsCertJa4x: Array("certificate".utf8), .tlsJa4s: Array("q13".utf8),
                .tlsCipher: Array("TLS_AES_256_GCM_SHA384".utf8), .quicCyu: Array("example".utf8),
                .tlsSni: Array("quic.example.com".utf8), .tlsAlpn: Array("h3".utf8),
            ]
            let event = FlowEvent.transaction(tx, time)
            let lines = try EveEventRenderer().jsonLines(for: event)
            let line = try #require(lines.first)
            let json = try #require(JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any])
            #expect(json["event_type"] as? String == kind)
            let payload = try #require(json[kind] as? [String: Any])
            let record = try #require(kind == "ssh" ? payload["server"] as? [String: Any] : payload)
            for (key, value) in fields { #expect(record[key] as? String == value) }
            let zeek = try #require(ZeekEventRenderer().lines(for: event).first)
            #expect(zeek.log == (kind == "dtls" ? "ssl" : kind))
        }
    }
}
