import Foundation
import SwiftBeatZeek
import SwiftFlowCore
import Testing

@testable import SwiftBeatCapture
@testable import SwiftBeatCore

/// The logs and policy events of remote shells and of ONC RPC.
@Suite("Remote shells and file sharing")
struct RemoteServiceLogTests {
    private func login(
        _ type: String, _ query: String, _ response: String?, _ status: Transaction.Status = .ok
    ) -> [PolicyValue?] {
        var value = Transaction(
            type: type, transport: .tcp, client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 4000),
            server: FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 23), start: .zero, latency: nil, status: status,
            query: query, response: response, bytesOut: 1, bytesIn: 1)
        value.buffers = [.loginUser: Array("ann".utf8)]
        let events = PolicyEvent.from(.transaction(TransactionEvent(transaction: value), Date()))
        #expect(events.first?.name == "\(type)_request")
        let event = events.first { $0.name == "login_attempt" }
        return [event?["user"], event?["success"]]
    }

    @Test("Logins raise an event")
    func logins() {
        #expect(login("telnet", "LOGIN ann", "accepted") == [.string("ann"), .bool(true)])
        #expect(login("telnet", "LOGIN ann", "refused", .error) == [.string("ann"), .bool(false)])
        #expect(login("telnet", "LOGIN ann", nil, .unanswered) == [nil, nil])
        #expect(login("telnet", "SESSION", nil) == [nil, nil])
        #expect(login("rlogin", "LOGIN ann", "accepted") == [.string("ann"), .bool(true)])
        #expect(login("rsh", "uname", "OK") == [.string("ann"), .bool(true)])
        #expect(login("rsh", "uname", "Permission denied.", .error) == [.string("ann"), .bool(false)])
        #expect(login("rsh", "uname", "No more processes.", .error) == [nil, nil])
    }

    @Test("Telnet and RPC over UDP reach their logs")
    func capture() async throws {
        let ack = PcapFixture.TCPFlags(ack: true)
        var (client, server): (UInt32, UInt32) = (1001, 5001)
        func tcp(_ text: String, client isClient: Bool) -> [UInt8] {
            let bytes = Array(text.utf8)
            defer { if isClient { client += UInt32(bytes.count) } else { server += UInt32(bytes.count) } }
            return PcapFixture.tcpFrame(
                fromClient: isClient, seq: isClient ? client : server, ack: isClient ? server : client, flags: ack,
                payload: bytes, serverPort: 23)
        }
        func words(_ values: UInt32...) -> [UInt8] {
            values.flatMap { value in [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) } }
        }
        let call = words(7, 0, 2, 100_005, 3, 1, 0, 0, 0, 0, 5) + Array("/home".utf8) + [0, 0, 0]
        let frames = [
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1000, ack: 0, flags: .init(syn: true), payload: [], serverPort: 23),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true), payload: [], serverPort: 23),
            tcp("login: ", client: false), tcp("ann\r\n", client: true), tcp("ann\r\nPassword: ", client: false),
            tcp("s3cret\r\n", client: true), tcp("\r\nLogin incorrect\r\nlogin: ", client: false),
            PcapFixture.udpFrame(port: 20048, payload: call),
        ]
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        let url = try PcapFixture.write(frames: frames)
        defer {
            try? FileManager.default.removeItem(atPath: directory)
            try? FileManager.default.removeItem(at: url)
        }
        let logs = LogSet(directory: directory, format: .json)
        _ = try await AnalysisEngine().run(openFileSource(path: url.path, filter: nil).packets(), logs: logs)
        logs.close()
        #expect(logs.totals.protocols == ["telnet": 1, "mount": 1])
        func read(_ log: String) throws -> String { try String(contentsOfFile: "\(directory)/\(log).log", encoding: .utf8) }
        let telnet = try read("telnet")
        #expect(telnet.contains(#""request":"LOGIN ann""#))
        #expect(telnet.contains(#""response":"refused""#))
        #expect(!telnet.contains("s3cret"))
        let mount = try read("mount")
        #expect(mount.contains(#""outcome":"unanswered""#))
        #expect(mount.contains(#""version":"3""#))
        let connections = try read("conn")
        #expect(connections.contains(#""service":"telnet""#))
        #expect(connections.contains(#""service":"mount""#))
    }
}
