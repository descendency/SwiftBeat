import Foundation
import SwiftBeatCapture
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// DNP3, and the devices and registers of Modbus.
@Suite("Industrial networks")
struct IndustrialLogTests {
    /// The logs of one connection, by name.
    private func logs(
        _ steps: [(client: Bool, bytes: [UInt8])], port: UInt16, layout: LogLayout
    ) async throws -> [String: [String]] {
        let ack = PcapFixture.TCPFlags(ack: true)
        var (client, server): (UInt32, UInt32) = (1001, 5001)
        func tcp(_ fromClient: Bool, _ bytes: [UInt8], _ flags: PcapFixture.TCPFlags, back: UInt32 = 0) -> [UInt8] {
            PcapFixture.tcpFrame(
                fromClient: fromClient, seq: (fromClient ? client : server) - back, ack: fromClient ? server : client,
                flags: flags, payload: bytes, serverPort: port)
        }
        var frames = [tcp(true, [], .init(syn: true), back: 1), tcp(false, [], .init(syn: true, ack: true), back: 1)]
        for step in steps {
            frames.append(tcp(step.client, step.bytes, ack))
            if step.client { client += UInt32(step.bytes.count) } else { server += UInt32(step.bytes.count) }
        }
        let directory = NSTemporaryDirectory() + "sblogs-\(UUID().uuidString)"
        let url = try PcapFixture.write(frames: frames)
        defer {
            try? FileManager.default.removeItem(atPath: directory)
            try? FileManager.default.removeItem(at: url)
        }
        let logs = LogSet(directory: directory, format: .tsv, layout: layout)
        _ = try await AnalysisEngine().run(openFileSource(path: url.path, filter: nil).packets(), logs: logs)
        logs.close()
        var out: [String: [String]] = [:]
        for name in try FileManager.default.contentsOfDirectory(atPath: directory) {
            let text = try String(contentsOfFile: directory + "/" + name, encoding: .utf8)
            out[name] = text.split(separator: "\n").filter { !$0.hasPrefix("#") && !$0.hasPrefix("ts\t") }.map(String.init)
        }
        return out
    }

    /// A frame with a whole message between the stations 1 and 10.
    private func dnp3(_ body: [UInt8], fromMaster: Bool = true) -> [UInt8] {
        func sealed(_ block: [UInt8]) -> [UInt8] {
            var sum: UInt16 = 0
            for byte in block {
                sum ^= UInt16(byte)
                for _ in 0..<8 { sum = sum & 1 == 0 ? sum >> 1 : sum >> 1 ^ 0xa6bc }
            }
            return block + [UInt8(~sum & 0xff), UInt8(~sum >> 8)]
        }
        precondition(body.count < 16)
        let control: [UInt8] = [5, 0x64, UInt8(body.count + 6), fromMaster ? 0xc4 : 0x44]
        let addresses: [UInt8] = fromMaster ? [10, 0, 1, 0] : [1, 0, 10, 0]
        return sealed(control + addresses) + sealed([0xc0] + body)
    }

    private var session: [(client: Bool, bytes: [UInt8])] {
        [
            (false, dnp3([0xf0, 130, 0x10, 0], fromMaster: false)), (true, dnp3([0xd0, 0])),
            (false, dnp3([0xf1, 130, 0, 0], fromMaster: false)), (true, dnp3([0xc1, 1, 60, 2, 6])),
            (false, dnp3([0xc1, 129, 0, 4], fromMaster: false)), (true, dnp3([0xc2, 99])), (true, dnp3([0xc3, 0])),
        ]
    }

    @Test("dnp3.log with Zeek's columns has a line for each answer and the last request")
    func zeekDNP3() async throws {
        let all = try await logs(session, port: 20000, layout: .zeek)
        let lines = try #require(all["dnp3.log"]).map { $0.split(separator: "\t").suffix(3).joined(separator: " ") }
        #expect(
            lines == [
                "- UNSOLICITED_RESPONSE 4096", "CONFIRM UNSOLICITED_RESPONSE 0", "READ RESPONSE 4", "CONFIRM - -",
            ])
        #expect(all["conn.log"]?.first?.contains("\tdnp3_tcp\t") == true)
    }

    @Test("dnp3.log in the usual layout has a line for each request")
    func dnp3() async throws {
        let all = try await logs(session, port: 20001, layout: .swiftbeat)
        let lines = try #require(all["dnp3.log"]).map { $0.split(separator: "\t").dropFirst(7).joined(separator: "|") }
        #expect(lines.count == 4)
        #expect(lines.contains { $0.hasPrefix("READ outstation 10|PARAMETER_ERROR|error|READ|1|10|") && $0.contains("object=60:2") })
        #expect(lines.contains { $0.hasPrefix("FUNCTION_99 outstation 10|-|unanswered") })
        #expect(all["conn.log"]?.first?.contains("\tdnp3\t") == true && all["known_modbus.log"] == nil)
    }

    private func modbus(_ id: UInt8, _ body: [UInt8]) -> [UInt8] { [0, id, 0, 0, 0, UInt8(body.count + 1), 1] + body }
    private func read(_ id: UInt8, _ values: [UInt8]) -> [(client: Bool, bytes: [UInt8])] {
        [
            (true, modbus(id, [3, 0, 99, 0, UInt8(values.count)])),
            (false, modbus(id, [3, UInt8(values.count * 2)] + values.flatMap { [0, $0] })),
        ]
    }

    @Test("Each Modbus host has one line, and each changed register")
    func registers() async throws {
        var steps = read(1, [5, 6])
        steps += read(2, [5, 6])
        steps += read(3, [5, 7, 1])
        steps += read(4, [8])
        steps.append((true, modbus(5, [3, 0, 99, 0, 1])))
        let all = try await logs(steps, port: 502, layout: .zeek)
        let hosts = (all["known_modbus.log"] ?? []).map { (line: String) in line.split(separator: "\t").last! }
        #expect(hosts == ["Known::MODBUS_MASTER", "Known::MODBUS_SLAVE"])
        let changes = try #require(all["modbus_register_change.log"]).map { $0.split(separator: "\t").suffix(4).dropLast().joined(separator: " ") }
        #expect(changes == ["101 6 7", "100 5 8"])
        let usual = try await logs(steps, port: 502, layout: .swiftbeat)
        #expect(Set(usual.keys) == ["conn.log", "modbus.log"])
    }

    @Test("Hosts are logged again after a day, and the memory has limits")
    func limits() {
        func event(_ host: Int, _ value: Int, day: Int = 0) -> (Transaction, CaptureTime) {
            var facts = ProtocolFacts()
            facts.add("register", "0")
            facts.add("values", "\(value),0")
            func end(_ host: Int) -> FlowEndpoint { FlowEndpoint(address: IPAddress("10.0.0.\(host)")!, port: 502) }
            let time = CaptureTime(wallClock: Date(timeIntervalSince1970: Double(day) * 86_400), offset: .seconds(day * 86_400))
            return (
                Transaction(
                    type: "modbus", transport: .tcp, client: end(1), server: end(host), start: time.offset, latency: nil,
                    status: .ok, query: nil, response: nil, bytesOut: 0, bytesIn: 0, facts: [facts]),
                time
            )
        }
        func changes(_ devices: inout ZeekModbusDevices, _ events: [(Transaction, CaptureTime)]) -> [String] {
            events.flatMap { devices.rows(for: $0.0, $0.1) }.map(\.log)
        }
        var hosts = ZeekModbusDevices()
        #expect(changes(&hosts, [event(2, 1), event(2, 1), event(2, 1, day: 1)]) == Array(repeating: "known_modbus", count: 4))
        // Two registers of each device, so the third device takes the place of the first.
        for var devices in [ZeekModbusDevices(maxDevices: 2), ZeekModbusDevices(maxRegisters: 5)] {
            _ = changes(&devices, [event(2, 1), event(3, 1, day: 1), event(4, 1, day: 2)])
            #expect(changes(&devices, [event(3, 2, day: 2)]).contains("modbus_register_change"))
            #expect(!changes(&devices, [event(2, 2, day: 2)]).contains("modbus_register_change"))
        }
    }
}
