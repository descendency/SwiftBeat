import Foundation
import SwiftBeatZeek
import SwiftFlowCore
import Testing

@testable import SwiftBeatCapture
@testable import SwiftBeatCore

/// The logs and policy events of NetBIOS, Ident, Finger, BitTorrent, Gnutella and NCP.
@Suite("NetBIOS, peers and NetWare")
struct PeerNetworkLogTests {
    private func events(_ type: String, _ query: String, _ status: Transaction.Status = .ok) -> [PolicyEvent] {
        var value = Transaction(
            type: type, transport: .tcp, client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 4000),
            server: FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 524), start: .zero, latency: nil, status: status,
            query: query, response: nil, bytesOut: 1, bytesIn: 1)
        value.buffers = [.ncpUser: Array("ANN".utf8), .bitTorrentHash: Array("00ff".utf8)]
        return PolicyEvent.from(.transaction(TransactionEvent(transaction: value), Date()))
    }

    @Test("Each protocol has an event, and NetWare has logins")
    func policy() {
        for type in ["netbios", "ident", "finger", "bittorrent", "gnutella", "ncp"] {
            #expect(events(type, "X").map(\.name) == ["\(type)_request"])
        }
        let tracker = events("bittorrent-tracker", "ANNOUNCE 00ff").first
        #expect(tracker?.name == "bittorrent_tracker_request")
        #expect(tracker?["info_hash"] == .string("00ff"))
        let login = events("ncp", "BINDERY.KEYED_LOGIN", .error).first { $0.name == "login_attempt" }
        #expect(login?["user"] == .string("ANN"))
        #expect(login?["success"] == .bool(false))
        #expect(events("ncp", "BINDERY.GET_LOGIN_KEY").count == 1)
    }

    /// A question for `FILES<20>`, a query of the hash table, and a request to a tracker.
    private func logs(_ make: (String) throws -> LogSet) async throws -> (String) -> String {
        let name = Array("FILES".utf8) + [UInt8](repeating: 0x20, count: 11)
        let encoded: [UInt8] = name.flatMap { (byte: UInt8) -> [UInt8] in [0x41 + byte >> 4, 0x41 + byte & 15] }
        let question: [UInt8] =
            joined([0, 7, 1, 0x10, 0, 1, 0, 0, 0, 0, 0, 0, 32], encoded, [0, 0, 32, 0, 1])
        let hash = (1...20).map { "%" + ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
        let announce = Array("GET /announce?info_hash=\(hash)&peer_id=-TR4050-abcdefghijkl&port=1&left=0 HTTP/1.1\r\nHost: t\r\n\r\n".utf8)
        let answer = Array("HTTP/1.1 200 OK\r\nContent-Length: 25\r\n\r\nd8:intervali60e5:peers0:e".utf8)
        let (syn, ack) = (PcapFixture.TCPFlags(syn: true), PcapFixture.TCPFlags(ack: true))
        let frames = [
            PcapFixture.udpFrame(port: 137, payload: question),
            PcapFixture.udpFrame(port: 6881, payload: Array("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:ab1:y1:qe".utf8)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, ack: 0, flags: syn, payload: [], serverPort: 6969),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true), payload: [], serverPort: 6969),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: ack, payload: announce, serverPort: 6969),
            PcapFixture.tcpFrame(fromClient: false, seq: 5001, ack: 1001 + UInt32(announce.count), flags: ack, payload: answer, serverPort: 6969),
        ]
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        let url = try PcapFixture.write(frames: frames)
        defer {
            try? FileManager.default.removeItem(atPath: directory)
            try? FileManager.default.removeItem(at: url)
        }
        let logs = try make(directory)
        _ = try await AnalysisEngine().run(openFileSource(path: url.path, filter: nil).packets(), logs: logs)
        logs.close()
        let all = try FileManager.default.contentsOfDirectory(atPath: directory).reduce(into: [String: String]()) {
            $0[$1] = try String(contentsOfFile: "\(directory)/\($1)", encoding: .utf8)
        }
        return { all["\($0).log"] ?? "" }
    }

    @Test("Datagrams and trackers reach their logs")
    func capture() async throws {
        let read = try await logs { LogSet(directory: $0, format: .json) }
        #expect(read("dns").contains("FILES<20>"))
        #expect(read("bittorrent").contains(#""request":"DHT ping""#))
        let tracker = read("bittorrent_tracker")
        #expect(tracker.contains(#""client":"Transmission 4050""#))
        #expect(tracker.contains(#""response":"0 peers""#))
        #expect(read("http").contains("/announce"))
        #expect(read("conn").contains(#""service":"http,bittorrent-tracker""#))
    }

    @Test("The layout of Zeek")
    func zeek() async throws {
        let read = try await logs { LogSet(directory: $0, layout: .zeek) }
        let row = read("dns").split(separator: "\n").last { !$0.hasPrefix("#") } ?? ""
        #expect(row.contains("\tFILES\t1\tC_INTERNET\t32\tNIMLOC\t"))
        #expect(row.hasSuffix("\tnetbios-query"))
        #expect(read("conn").contains("\thttp,bittorrenttracker\t"))
    }
}
