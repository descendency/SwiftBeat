import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("TLS analyzer")
struct TLSAnalyzerTests {
    private let id = TCPConnectionID(
        client: Endpoint(address: "10.0.0.2", port: 51000),
        server: Endpoint(address: "93.184.216.34", port: 443)
    )

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [TransactionEvent] {
        var analyzer = TLSConnectionAnalyzer(connection: id)
        var events: [TransactionEvent] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    @Test("A ClientHello/ServerHello handshake yields one ok event with SNI")
    func handshake() {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0x1301, negotiatedVersion: 0x0304))), 0.03),
        ])
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.type == "tls")
        #expect(event.status == .ok)
        #expect(event.query == "example.com")
        #expect(event.response == "TLS 1.3, TLS_AES_128_GCM_SHA256")
        #expect(event.durationMilliseconds == 30)
        #expect(event.inspectionFields[.tlsSni] == Array("example.com".utf8))
    }

    @Test("The negotiated cipher and version are read from the ServerHello")
    func cipherAndVersion() {
        // TLS 1.2: the analyzer waits past the ServerHello for a
        // certificate message; the ChangeCipherSpec says none is coming.
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "test.internal"))), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303) + TLSFixture.changeCipherSpecRecord())), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].response == "TLS 1.2, ECDHE_RSA_AES128_GCM_SHA256")
    }

    @Test("A TLS 1.2 handshake with only a ServerHello settles at close")
    func settlesAtClose() {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "late.example"))), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303))), 0.01),
            (.closed(.finished), 1),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query == "late.example")
    }

    @Test("The handshake event carries JA3, JA3S, and version fields")
    func fingerprintFields() {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0x1301, negotiatedVersion: 0x0304))), 0.03),
        ])
        #expect(events.count == 1)
        let event = events[0]
        // JA3/JA3S are 32-hex-digit MD5s; exact values depend on the
        // fixture's offered lists, so shape-check them.
        let ja3 = event.inspectionText(.tlsJa3)
        let ja3s = event.inspectionText(.tlsJa3s)
        #expect(ja3?.count == 32)
        #expect(ja3s?.count == 32)
        #expect(ja3 != ja3s)
        #expect(event.inspectionText(.tlsVersion) == "TLS 1.3")
        #expect(event.inspectionText(.tlsCipher) == "TLS_AES_128_GCM_SHA256")
    }

    @Test("A fatal alert is reported as an error")
    func alert() {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.data(.serverToClient, Data(TLSFixture.alertRecord())), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .error)
        #expect(events[0].query == "example.com")
    }

    @Test("A ClientHello with no ServerHello is unanswered at close")
    func incompleteHandshake() {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.closed(.timedOut), 5),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .unanswered)
        #expect(events[0].query == "example.com")
    }

    @Test("A ClientHello split across two data events still parses")
    func splitClientHello() {
        let hello = TLSFixture.clientHello(serverName: "split.example")
        let mid = hello.count / 2
        let events = run([
            (.data(.clientToServer, Data(hello[0..<mid])), 0),
            (.data(.clientToServer, Data(hello[mid...])), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello())), 0.02),
        ])
        #expect(events.count == 1)
        #expect(events[0].query == "split.example")
    }

    @Test("Non-TLS bytes on the port produce no event")
    func nonTLS() {
        let events = run([
            (.data(.clientToServer, Data("GET / HTTP/1.1\r\n\r\n".utf8)), 0),
            (.closed(.finished), 1),
        ])
        #expect(events.isEmpty)
    }
}

@Suite("Analyzer registry dispatch")
struct AnalyzerRegistryTests {
    private func offset(_ seconds: Double) -> Duration { .seconds(seconds) }

    @Test("Connections route to analyzers by server port")
    func portDispatch() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)

        let httpID = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40000),
            server: Endpoint(address: "1.2.3.4", port: 80)
        )
        let tlsID = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40001),
            server: Endpoint(address: "1.2.3.4", port: 443)
        )

        var events: [TransactionEvent] = []
        // Interleave two connections of different protocols.
        events += registry.observe(.opened(httpID), at: offset(0))
        events += registry.observe(.opened(tlsID), at: offset(0))
        events += registry.observe(
            .data(httpID, .clientToServer, Data("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)),
            at: offset(0)
        )
        events += registry.observe(
            .data(tlsID, .clientToServer, Data(TLSFixture.clientHello(serverName: "secure.example"))),
            at: offset(0)
        )
        events += registry.observe(
            .data(tlsID, .serverToClient, Data(TLSFixture.serverHello())),
            at: offset(0.01)
        )
        events += registry.observe(
            .data(httpID, .serverToClient, Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)),
            at: offset(0.02)
        )

        let http = events.first { $0.type == "http" }
        let tls = events.first { $0.type == "tls" }
        #expect(http?.query == "GET /")
        #expect(tls?.query == "secure.example")
        #expect(events.count == 2)
    }

    @Test("Connections on unregistered ports are ignored")
    func unregisteredPort() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: Endpoint(address: "10.0.0.2", port: 40000),
            server: Endpoint(address: "1.2.3.4", port: 9999)  // not registered
        )
        var events: [TransactionEvent] = []
        events += registry.observe(.opened(id), at: offset(0))
        events += registry.observe(
            .data(id, .clientToServer, Data("anything".utf8)),
            at: offset(0)
        )
        events += registry.observe(.closed(id, .finished), at: offset(1))
        #expect(events.isEmpty)
        #expect(registry.activeConnectionCount == 0)
    }

    @Test("Custom port registration overrides defaults")
    func customPorts() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self, ports: [8081])
        #expect(registry.registeredPorts.contains(8081))
        #expect(!registry.registeredPorts.contains(80))
    }
}
