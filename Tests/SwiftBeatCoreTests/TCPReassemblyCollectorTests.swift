import SwiftBeatCapture
import Foundation
import Testing
@testable import SwiftBeatCore

@Suite("TCP reassembly collector")
struct TCPReassemblyCollectorTests {
    private func collect(
        frames: [[UInt8]]
    ) async throws -> (summary: TCPSummary, events: [TCPStreamEvent]) {
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let reader = try openFileSource(path: url.path, filter: nil)
        final class Box: @unchecked Sendable {
            var events: [TCPStreamEvent] = []
        }
        let box = Box()
        let summary = try await TCPReassemblyCollector().run(reader.packets()) {
            box.events.append($0)
        }
        return (summary, box.events)
    }

    private func reassembled(
        _ events: [TCPStreamEvent],
        _ direction: TCPDirection
    ) -> String {
        let bytes = events.reduce(into: Data()) { acc, event in
            if case let .data(_, eventDirection, data) = event, eventDirection == direction {
                acc.append(data)
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    // Canary for the whole reassembly path against real decoded packets:
    // handshake, an out-of-order request, a response, and a clean close.
    @Test("A full connection reassembles both directions in order")
    func endToEndConnection() async throws {
        let flags = PcapFixture.TCPFlags.self
        _ = flags  // (documentation of the flags type in use)

        let frames: [[UInt8]] = [
            // Handshake.
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true)),
            // Client request, second half first (out of order).
            PcapFixture.tcpFrame(fromClient: true, seq: 1006, flags: .init(ack: true, psh: true), payload: Array("hi\r\n\r\n".utf8)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, flags: .init(ack: true), payload: Array("GET /".utf8)),
            // Server response.
            PcapFixture.tcpFrame(fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: Array("HTTP/1.0 200\r\n".utf8)),
            // Clean shutdown: client FIN then server FIN.
            PcapFixture.tcpFrame(fromClient: true, seq: 1012, flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5015, flags: .init(ack: true, fin: true)),
        ]

        let (summary, events) = try await collect(frames: frames)

        #expect(summary.connections == 1)
        #expect(summary.closedClean == 1)
        #expect(summary.reset == 0)
        #expect(summary.captureEnded == 0)

        // Client request reassembled in order despite arriving reversed.
        #expect(reassembled(events, .clientToServer) == "GET /hi\r\n\r\n")
        #expect(reassembled(events, .serverToClient) == "HTTP/1.0 200\r\n")

        // Client identity comes from the SYN. (The endpoints are
        // SwiftFlow's, so compare their rendered form.)
        guard case let .opened(id) = events.first else {
            Issue.record("expected opened first")
            return
        }
        #expect(id.client.description == "10.0.0.2:49152")
        #expect(id.server.description == "93.184.216.34:80")
    }

    @Test("An unfinished connection is reported as still open at flush")
    func unfinishedConnection() async throws {
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, flags: .init(ack: true), payload: Array("data".utf8)),
        ]
        let (summary, events) = try await collect(frames: frames)
        #expect(summary.captureEnded == 1)
        #expect(summary.closedClean == 0)
        #expect(reassembled(events, .clientToServer) == "data")
    }
}
