import Foundation
import Testing
@testable import SwiftBeatCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Phase 31: SSH analyzer (banner + HASSH) and dynamic protocol detection.
@Suite("SSH analyzer")
struct SSHTests {
    private let id = TCPConnectionID(
        client: Endpoint(address: "10.0.0.2", port: 51000),
        server: Endpoint(address: "1.2.3.4", port: 22)
    )

    /// Builds a KEXINIT SSH binary packet from the ten algorithm lists.
    private func kexInit(_ lists: [String]) -> [UInt8] {
        precondition(lists.count == 10)
        var payload: [UInt8] = [20]                       // SSH_MSG_KEXINIT
        payload += [UInt8](repeating: 0, count: 16)       // cookie
        for list in lists {
            let bytes = Array(list.utf8)
            payload += [
                UInt8(bytes.count >> 24), UInt8((bytes.count >> 16) & 0xFF),
                UInt8((bytes.count >> 8) & 0xFF), UInt8(bytes.count & 0xFF),
            ]
            payload += bytes
        }
        payload += [0]                                    // first_kex_packet_follows
        payload += [0, 0, 0, 0]                           // reserved

        let paddingLength = 4
        let packetLength = 1 + payload.count + paddingLength
        var packet: [UInt8] = [
            UInt8(packetLength >> 24), UInt8((packetLength >> 16) & 0xFF),
            UInt8((packetLength >> 8) & 0xFF), UInt8(packetLength & 0xFF),
            UInt8(paddingLength),
        ]
        packet += payload
        packet += [UInt8](repeating: 0, count: paddingLength)
        return packet
    }

    /// The ten lists a client might send.
    private let clientLists = [
        "curve25519-sha256", "ssh-ed25519",
        "aes128-ctr", "aes256-ctr",           // enc c2s / s2c
        "hmac-sha2-256", "hmac-sha2-512",      // mac c2s / s2c
        "none", "none",                        // comp c2s / s2c
        "", "",
    ]

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [TransactionEvent] {
        var analyzer = SSHConnectionAnalyzer(connection: id)
        var events: [TransactionEvent] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    @Test("A banner + KEXINIT exchange yields one ssh event with versions and HASSH")
    func handshake() throws {
        var clientBytes = Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)
        clientBytes += kexInit(clientLists)
        var serverBytes = Array("SSH-2.0-OpenSSH_8.9p1\r\n".utf8)
        serverBytes += kexInit(clientLists)  // same lists for simplicity

        let events = run([
            (.data(.clientToServer, Data(clientBytes)), 0),
            (.data(.serverToClient, Data(serverBytes)), 0.01),
        ])
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.type == "ssh")
        #expect(event.inspectionText(.sshClientVersion) == "SSH-2.0-OpenSSH_9.6")
        #expect(event.inspectionText(.sshServerVersion) == "SSH-2.0-OpenSSH_8.9p1")

        // HASSH = MD5(kex;enc_c2s;mac_c2s;comp_c2s).
        let expected = Insecure.MD5.hash(data: Data(
            "curve25519-sha256;aes128-ctr;hmac-sha2-256;none".utf8
        )).map { String(format: "%02x", $0) }.joined()
        #expect(event.inspectionText(.sshHassh) == expected)
    }

    @Test("HASSHServer uses the server-to-server algorithm lists")
    func hasshServer() throws {
        let packet = kexInit(clientLists)
        let clientBytes = Array("SSH-2.0-cli\r\n".utf8) + packet
        let serverBytes = Array("SSH-2.0-srv\r\n".utf8) + packet
        let events = run([
            (.data(.clientToServer, Data(clientBytes)), 0),
            (.data(.serverToClient, Data(serverBytes)), 0.01),
        ])
        // The server HASSH uses the s2c lists: enc_s2c, mac_s2c, comp_s2c.
        let expectedServer = Insecure.MD5.hash(data: Data(
            "curve25519-sha256;aes256-ctr;hmac-sha2-512;none".utf8
        )).map { String(format: "%02x", $0) }.joined()
        #expect(events[0].inspectionText(.sshHasshServer) == expectedServer)
    }

    @Test("A split banner across two chunks still parses")
    func splitBanner() {
        var client = Array("SSH-2.0-".utf8)
        let events1: [TransactionEvent]
        var analyzer = SSHConnectionAnalyzer(connection: id)
        events1 = analyzer.handle(.data(.clientToServer, Data(client)), at: .seconds(0))
        #expect(events1.isEmpty)
        client = Array("OpenSSH_9.6\r\n".utf8) + kexInit(clientLists)
        _ = analyzer.handle(.data(.clientToServer, Data(client)), at: .seconds(0))
        let serverBytes = Array("SSH-2.0-srv\r\n".utf8) + kexInit(clientLists)
        let out = analyzer.handle(.data(.serverToClient, Data(serverBytes)), at: .seconds(0.01))
        #expect(out.first?.inspectionText(.sshClientVersion) == "SSH-2.0-OpenSSH_9.6")
    }

    @Test("An ssh.log record maps the analyzer fields")
    func sshLogRecord() throws {
        var event = TransactionEvent(
            type: "ssh", transport: "tcp",
            client: id.client, server: id.server,
            startSeconds: 0, durationMilliseconds: 5, status: .ok,
            query: "SSH-2.0-cli", response: "SSH-2.0-srv", bytesOut: 0, bytesIn: 0, uid: "CSSH"
        )
        event.inspectionFields[.sshClientVersion] = Array("SSH-2.0-cli".utf8)
        event.inspectionFields[.sshHassh] = Array("abc123".utf8)
        let record = try #require(SSHLogRecord(event: event, date: Date(timeIntervalSince1970: 100)))
        #expect(record.client == "SSH-2.0-cli")
        #expect(record.hassh == "abc123")
        #expect(record.uid == "CSSH")
    }
}

/// Phase 31: dynamic protocol detection routes off-port connections.
@Suite("Dynamic protocol detection")
struct DPDTests {
    @Test("HTTP on a non-standard port is detected by content")
    func httpOffPort() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)

        // Port 8081 is not in HTTP's default ports.
        let id = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40000),
            server: Endpoint(address: "1.2.3.4", port: 8081)
        )
        var events: [TransactionEvent] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        events += registry.observe(
            .data(id, .clientToServer, Data("GET /x HTTP/1.1\r\nHost: h\r\n\r\n".utf8)),
            at: .seconds(0)
        )
        events += registry.observe(
            .data(id, .serverToClient, Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)),
            at: .seconds(0.01)
        )
        #expect(events.contains { $0.type == "http" && $0.query == "GET /x" })
    }

    @Test("SSH on a non-standard port is detected by its banner")
    func sshOffPort() {
        var registry = AnalyzerRegistry()
        registry.register(SSHConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40000),
            server: Endpoint(address: "1.2.3.4", port: 2222)  // off-port SSH
        )
        _ = registry.observe(.opened(id), at: .seconds(0))
        _ = registry.observe(
            .data(id, .clientToServer, Data("SSH-2.0-client\r\n".utf8)),
            at: .seconds(0)
        )
        // The connection was claimed by the SSH analyzer (active count > 0).
        #expect(registry.activeConnectionCount == 1)
    }

    @Test("Non-protocol content on an unknown port is left alone")
    func unknownContentIgnored() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        let id = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40000),
            server: Endpoint(address: "1.2.3.4", port: 12345)
        )
        _ = registry.observe(.opened(id), at: .seconds(0))
        _ = registry.observe(.data(id, .clientToServer, Data("random junk".utf8)), at: .seconds(0))
        #expect(registry.activeConnectionCount == 0)
    }
}
