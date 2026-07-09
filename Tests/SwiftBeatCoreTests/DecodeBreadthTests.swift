import Foundation
import SwiftPacket
import Testing

@testable import SwiftBeatCore

/// Phase 19: ICMP identity, VLAN inner flows, and pcapng input.
@Suite("Decode breadth")
struct DecodeBreadthTests {
    /// Wraps a fixture frame as if it were captured off the wire.
    private func captured(_ frame: [UInt8]) -> CapturedPacket {
        CapturedPacket(
            data: Data(frame),
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1_700_000_000),
                captureLength: frame.count,
                originalLength: frame.count
            ),
            linkType: .ethernet
        )
    }

    @Test("An ICMP echo request inspects as icmp with type and code")
    func icmpInspection() throws {
        let frame = PcapFixture.icmpFrame(type: 8, code: 0)
        let inspection = try #require(packetInspection(from: captured(frame)))

        #expect(inspection.transport == .icmp)
        #expect(inspection.icmpType == 8)
        #expect(inspection.icmpCode == 0)
        #expect(inspection.sourceAddress == "10.0.0.2")
        #expect(inspection.destinationAddress == "192.0.2.1")
        #expect(inspection.sourcePort == nil)
        // Content rules see the echo payload past the id/seq words.
        #expect(!inspection.payload.isEmpty)
    }

    @Test("A UDP packet exposes its payload for content matching")
    func udpPayload() throws {
        let frame = PcapFixture.dnsQueryFrame()
        let inspection = try #require(packetInspection(from: captured(frame)))
        #expect(inspection.transport == .udp)
        #expect(!inspection.payload.isEmpty)
    }

    @Test("An ICMP echo exchange folds into one connection, Zeek-style")
    func icmpConnection() throws {
        let request = try #require(
            connectionPacket(from: captured(PcapFixture.icmpFrame(type: 8, code: 0)))
        )
        let reply = try #require(
            connectionPacket(from: captured(PcapFixture.icmpFrame(
                type: 0, code: 0,
                source: (192, 0, 2, 1), destination: (10, 0, 0, 2)
            )))
        )
        #expect(request.transport == "icmp")
        #expect(request.icmpType == 8)
        #expect(request.key == reply.key)

        var tracker = ConnectionTracker()
        _ = tracker.observe(request)
        _ = tracker.observe(reply)
        let records = tracker.flush()

        #expect(records.count == 1)
        let record = try #require(records.first)
        #expect(record.proto == "icmp")
        // Zeek reports the ICMP type/code in the port columns.
        #expect(record.originatorPort == 8)
        #expect(record.responderPort == 0)
        #expect(record.originatorAddress == "10.0.0.2")
        #expect(record.connectionState == "SF")  // got a reply
    }

    @Test("Flow accounting labels ICMP by protocol name")
    func icmpFlowLabel() throws {
        let frame = PcapFixture.icmpFrame(type: 8, code: 0)
        let sample = try #require(
            FlowSample(captured: captured(frame), registry: .standard)
        )
        #expect(sample.key.transport == "icmp")
    }

    @Test("A VLAN-tagged DNS query still yields its inner UDP flow")
    func vlanInnerFlow() throws {
        let frame = PcapFixture.vlanTagged(PcapFixture.dnsQueryFrame(), vlan: 42)
        let sample = try #require(
            FlowSample(captured: captured(frame), registry: .standard)
        )
        #expect(sample.key.transport == "udp")
        #expect(sample.sourceEndpoint.port == 54321)

        let inspection = try #require(packetInspection(from: captured(frame)))
        #expect(inspection.transport == .udp)
        #expect(inspection.destinationPort == 53)
    }

    @Test("A pcapng capture file reads through openFileSource")
    func pcapngInput() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftbeat-fixture-\(UUID().uuidString)")
            .appendingPathExtension("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }

        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        for frame in [PcapFixture.icmpFrame(type: 8, code: 0), PcapFixture.dnsQueryFrame()] {
            writer.write(CapturedPacket(
                data: Data(frame),
                info: CaptureInfo(
                    timestamp: Date(timeIntervalSince1970: 1_700_000_000),
                    captureLength: frame.count,
                    originalLength: frame.count
                ),
                linkType: .ethernet
            ))
        }
        writer.close()

        let all = try openFileSource(path: url.path, filter: nil)
        var count = 0
        for try await _ in all.packets() { count += 1 }
        #expect(count == 2)

        // The BPF filter is evaluated in userspace on the pcapng path.
        let filtered = try openFileSource(path: url.path, filter: "udp")
        var udpOnly = 0
        for try await packet in filtered.packets() {
            udpOnly += 1
            #expect(packetInspection(from: packet)?.transport == .udp)
        }
        #expect(udpOnly == 1)
    }
}
