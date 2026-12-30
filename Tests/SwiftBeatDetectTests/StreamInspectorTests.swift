import Foundation
import SwiftBeatCore
import SwiftFlowCore
import Testing
@testable import SwiftBeatDetect

@Suite("Content split across TCP segments")
struct StreamInspectorTests {
    /// One connection, inspected on both paths as `ids` does it.
    private final class Session {
        let engine: DetectionEngine
        let streams: StreamInspector
        let flowbits = FlowbitStore()
        let id: TCPConnectionID

        init(_ rules: String, client: String = "10.0.0.2", server: String = "203.0.113.5") throws {
            engine = DetectionEngine(rules: RuleSet.parse(text: rules).rules)
            streams = engine.makeStreamInspector()
            id = TCPConnectionID(
                client: FlowEndpoint(address: try #require(IPAddress(client)), port: 50000),
                server: FlowEndpoint(address: try #require(IPAddress(server)), port: 80))
            _ = stream(.opened(id))
        }

        func stream(_ event: TCPStreamEvent) -> [Int] {
            streams.inspect(event, at: Date(timeIntervalSince1970: 1), flowbits: flowbits).map(\.sid)
        }

        /// The packet's alerts, then the alerts of the stream.
        func send(_ text: String, _ direction: StreamDirection = .clientToServer) -> [Int] {
            let (from, to) = direction == .clientToServer ? (id.client, id.server) : (id.server, id.client)
            let packet = PacketInspection(
                sourceAddress: from.address.description, destinationAddress: to.address.description,
                sourceIPv4: PacketInspection.parseIPv4(from.address.description),
                destinationIPv4: PacketInspection.parseIPv4(to.address.description),
                isIPv6: from.address.isIPv6, transport: .tcp,
                sourcePort: from.port, destinationPort: to.port, payload: Data(text.utf8))
            return engine.inspect(packet, flowbits: flowbits).map(\.sid)
                + stream(.data(id, direction, Data(text.utf8)))
        }
    }

    private let union = #"alert tcp any any -> any 80 (msg:"SQL"; content:"UNION SELECT"; nocase; sid:1;)"#

    @Test("Split content alerts once, whole content alerts once")
    func splitContent() throws {
        let session = try Session(union)
        #expect(session.engine.stats.streamRules == 1)
        #expect(session.send("GET /?q=1 UNION SEL") == [])
        #expect(session.send("ECT password") == [1])
        #expect(session.send(" FROM users") == [])
        #expect(session.send(" union select 2") == [1])
        #expect(session.send(" tail") == [])
        #expect(session.send(" UNION ") == [])
        #expect(session.send("SELECT 3") == [1])
    }

    @Test("One byte at a time still alerts, over IPv6 too")
    func singleBytes() throws {
        let session = try Session(union, client: "2001:db8::2", server: "2001:db8::5")
        #expect("x UNION SELECT y".flatMap { session.send(String($0)) } == [1])
    }

    @Test("Directions, connections and gaps do not join")
    func separation() throws {
        let session = try Session(union)
        #expect(session.send("UNION ") == [])
        #expect(session.send("SELECT", .serverToClient) == [])
        #expect(session.stream(.gap(session.id, .clientToServer, 5)) == [])
        #expect(session.send("SELECT") == [])
        #expect(session.send("UNION ") == [])
        #expect(session.stream(.closed(session.id, .finished)) == [])
        #expect(session.streams.connectionCount == 0)
        #expect(session.stream(.opened(session.id)) == [])
        #expect(session.send("SELECT") == [])
    }

    @Test("The rule header applies to the stream's direction")
    func direction() throws {
        let session = try Session(union)
        #expect(session.send("UNION ", .serverToClient) == [])
        #expect(session.send("SELECT", .serverToClient) == [])
    }

    @Test("offset and depth count from the start of the stream")
    func anchored() throws {
        let rule = #"alert tcp any any -> any 80 (content:"HELO"; depth:4; sid:2;)"#
        let start = try Session(rule)
        #expect(start.send("HE") == [])
        #expect(start.send("LO there") == [2])

        let later = try Session(rule)
        #expect(later.send("x HE") == [])
        #expect(later.send("LO there") == [])

        // The packet path counts from each packet: still one alert.
        let offset = try Session(#"alert tcp any any -> any 80 (content:"HELO"; offset:0; sid:2;)"#)
        #expect(offset.send("x") == [])
        #expect(offset.send("HELO") == [2])

        // Out of view once the kept bytes no longer reach the start.
        let far = try Session(rule)
        #expect(far.send(String(repeating: "x", count: 5000)) == [])
        #expect(far.send("HE") == [])
        #expect(far.send("LO") == [])
    }

    @Test("Relative content and pcre match across segments")
    func relativeAndPCRE() throws {
        let session = try Session("""
            alert tcp any any -> any 80 (content:"user="; content:"root"; distance:0; within:8; sid:3;)
            alert tcp any any -> any 80 (content:"id="; pcre:"/id=[0-9]{4}/"; sid:4;)
            """)
        #expect(session.send("user=") == [])
        #expect(session.send("root&id=12") == [3])
        #expect(session.send("34") == [4])
    }

    @Test("Old bytes are dropped, recent bytes are kept")
    func retention() throws {
        let session = try Session(#"alert tcp any any -> any 80 (content:"start"; content:"finish"; sid:5;)"#)
        let limit = StreamInspector.retainedBytes
        #expect(session.send("start" + String(repeating: ".", count: limit - 5)) == [])
        #expect(session.send("finish") == [5])

        let far = try Session(#"alert tcp any any -> any 80 (content:"start"; content:"finish"; sid:5;)"#)
        #expect(far.send("start" + String(repeating: ".", count: limit)) == [])
        #expect(far.send("finish") == [])
    }

    @Test("A split match sets and checks flowbits")
    func flowbits() throws {
        let session = try Session("""
            alert tcp any any -> any 80 (content:"LOGIN"; flowbits:set,auth; flowbits:noalert; sid:6;)
            alert tcp any any -> any 80 (content:"DELETE"; flowbits:isset,auth; sid:7;)
            """)
        #expect(session.send("DEL") == [])
        #expect(session.send("ETE ") == [])
        #expect(session.send("LOG") == [])
        #expect(session.send("IN ") == [])
        #expect(session.send("DEL") == [])
        #expect(session.send("ETE") == [7])
    }

    @Test("Rules about one packet stay on the packet path")
    func eligibility() throws {
        let session = try Session("""
            alert tcp any any -> any 80 (content:"abc"; dsize:3; sid:8;)
            alert tcp any any -> any 80 (content:"abc"; flags:S; sid:9;)
            alert tcp any any -> any 80 (content:!"abc"; sid:10;)
            alert tcp any any -> any 80 (msg:"header only"; sid:11;)
            alert udp any any -> any 80 (content:"abc"; sid:12;)
            """)
        #expect(session.engine.stats.streamRules == 0)
    }
}
