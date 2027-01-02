import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCapture
@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// The logs with and without the keys of the connections, and the flows of a router.
///
/// `Fixtures/secrets.pcap` holds 26 connections from SwiftPacketBench, and
/// `secrets.keys` their keys. `export-ipfix.pcap` holds 65 flows.
@Suite("Secrets and exported flows")
struct SecretsTests {
    private func fixture(_ name: String) throws -> URL {
        try #require(Bundle.module.url(forResource: "Fixtures/\(name)", withExtension: nil))
    }

    /// The lines of each log.
    private func logs(_ name: String, secrets: SessionSecrets = SessionSecrets()) async throws -> [String: [[String: Any]]] {
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        defer { try? FileManager.default.removeItem(atPath: directory) }
        let logs = LogSet(directory: directory, format: .json)
        let source = try openFileSource(path: try fixture(name).path, filter: nil)
        _ = try await AnalysisEngine(secrets: secrets).run(source.packets(), logs: logs)
        logs.close()
        var result: [String: [[String: Any]]] = [:]
        for file in try FileManager.default.contentsOfDirectory(atPath: directory) {
            let text = try String(contentsOfFile: directory + "/" + file, encoding: .utf8)
            result[file] = try text.split(separator: "\n").map {
                try #require(try JSONSerialization.jsonObject(with: Data($0.utf8)) as? [String: Any])
            }
        }
        return result
    }

    @Test("Only keys show what is inside encrypted connections")
    func keys() async throws {
        let sealed = try await logs("secrets.pcap")
        #expect(sealed["http.log"] == nil && sealed["files.log"] == nil && sealed["mysql.log"] == nil)
        #expect(sealed["ssl.log"]?.count == 20 && sealed["quic.log"]?.count == 6)

        let keys = String(decoding: try Data(contentsOf: try fixture("secrets.keys")), as: UTF8.self)
        let opened = try await logs("secrets.pcap", secrets: .parse(keys))
        #expect(opened["conn.log"]?.count == sealed["conn.log"]?.count)
        // HTTP/2 inside TLS, and HTTP/3 inside QUIC.
        let http = try #require(opened["http.log"])
        #expect(http.count == 19)
        let quic = Set(try #require(opened["quic.log"]).compactMap { $0["uid"] as? String })
        #expect(http.contains { quic.contains($0["uid"] as? String ?? "") })
        let login = try #require(opened["mysql.log"]?.first)
        #expect(login["request"] as? String == "LOGIN" && login["user"] as? String == "app")
        #expect((login["details"] as? [String: [String]])?["login"] == ["caching_sha2_password-full"])
        let data = try #require(opened["ftp_data.log"])
        #expect(data.map { $0["request"] as? String } == ["LIST", "secret.bin"])
        let file = try #require(opened["files.log"]?.first { $0["filename"] as? String == "secret.bin" })
        #expect(file["source"] as? String == "FTP-DATA" && file["total_bytes"] as? Int == 100)
    }

    @Test("The flows that a router reports reach netflow.log")
    func exportedFlows() async throws {
        let logs = try await logs("export-ipfix.pcap")
        #expect(logs["conn.log"]?.count == 1)
        let flows = try #require(logs["netflow.log"])
        #expect(flows.count == 65)
        let first = try #require(flows.first)
        #expect(first["id.orig_h"] as? String == "10.1.1.11" && first["id.resp_h"] as? String == "198.18.19.20")
        #expect(first["id.orig_p"] as? Int == 49152 && first["id.resp_p"] as? Int == 443)
        #expect(first["orig_pkts"] as? Int == 305 && first["orig_ip_bytes"] as? Int == 13262)
        #expect(first["resp_pkts"] as? Int == 590 && first["resp_ip_bytes"] as? Int == 876_391)
        #expect(first["orig_flags"] as? String == "FSPA" && first["proto"] as? String == "tcp")
        #expect(first["input"] as? String == "eth0" && first["output"] as? String == "eth1")
        #expect(first["end_reason"] as? String == "end" && first["version"] as? Int == 10)
        let start = try #require(first["start"] as? Double)
        #expect(abs(start - 1_700_000_000.004) < 0.0001)
    }

    @Test("The packets and counters of a switch reach their logs")
    func sampledPackets() async throws {
        let logs = try await logs("export-sflow.pcap")
        #expect(logs["conn.log"]?.first?["service"] as? String == "sflow" && logs["netflow.log"] == nil)
        let packet = try #require(logs["sflow.log"]?.first)
        #expect(packet["sampling"] as? Int == 20 && packet["orig_pkts"] as? Int == 1 && packet["start"] == nil)
        #expect((packet["details"] as? [String: [String]])?["bgpDestinationAsNumber"] == ["65002"])
        let counters = try #require(logs["sflow_counters.log"])
        let port = try #require(counters.first { $0["name"] as? String == "eth0" })
        #expect(port["source_type"] as? String == "interface" && port["state"] as? String == "up")
        #expect(port["in_bytes"] as? Int ?? 0 > 0 && port["speed"] as? Int == 1_000_000_000)
    }
}
