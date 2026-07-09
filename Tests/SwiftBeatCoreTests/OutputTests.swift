import Foundation
import Testing
@testable import SwiftBeatCore

/// Test double: records everything handed to it, and whether it was
/// flushed and closed.
private actor RecordingOutput: Output {
    private(set) var events: [TransactionEvent] = []
    private(set) var flushCount = 0
    private(set) var closed = false

    func write(_ event: TransactionEvent) async { events.append(event) }
    func flush() async { flushCount += 1 }
    func close() async { closed = true }
}

private func sampleEvent(
    type: String = "http",
    query: String? = "GET /",
    status: TransactionEvent.Status = .ok
) -> TransactionEvent {
    TransactionEvent(
        type: type,
        transport: "tcp",
        client: Endpoint(address: "10.0.0.2", port: 51000),
        server: Endpoint(address: "93.184.216.34", port: 80),
        startSeconds: 1.5,
        durationMilliseconds: 42,
        status: status,
        query: query,
        response: "200 OK",
        bytesOut: 120,
        bytesIn: 340
    )
}

@Suite("Output pipeline")
struct OutputPipelineTests {
    @Test("The pipeline fans every event to its outputs, then flushes and closes")
    func fanOutAndClose() async {
        let a = RecordingOutput()
        let b = RecordingOutput()
        let pipeline = OutputPipeline(outputs: [a, b])

        let (stream, continuation) = AsyncStream<TransactionEvent>.makeStream()
        continuation.yield(sampleEvent(query: "GET /one"))
        continuation.yield(sampleEvent(query: "GET /two"))
        continuation.finish()

        await pipeline.consume(stream)

        let aEvents = await a.events
        let bEvents = await b.events
        #expect(aEvents.count == 2)
        #expect(bEvents.count == 2)
        #expect(aEvents.first?.query == "GET /one")
        #expect(await a.flushCount == 1)
        #expect(await a.closed)
        #expect(await b.closed)
    }
}

@Suite("File output")
struct FileOutputTests {
    @Test("Events are written as decodable JSON lines")
    func writesJSONLines() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftbeat-out-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: url) }

        let output = try FileOutput(path: url.path)
        await output.write(sampleEvent(query: "GET /a"))
        await output.write(sampleEvent(query: "GET /b", status: .error))
        await output.close()

        let contents = try String(contentsOf: url, encoding: .utf8)
        let lines = contents.split(separator: "\n").map(String.init)
        #expect(lines.count == 2)

        let decoder = JSONDecoder()
        let first = try decoder.decode(TransactionEvent.self, from: Data(lines[0].utf8))
        let second = try decoder.decode(TransactionEvent.self, from: Data(lines[1].utf8))
        #expect(first.query == "GET /a")
        #expect(first.status == .ok)
        #expect(second.query == "GET /b")
        #expect(second.status == .error)
    }

    @Test("Appending to an existing file preserves earlier lines")
    func appends() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftbeat-append-\(UUID().uuidString).ndjson")
        defer { try? FileManager.default.removeItem(at: url) }

        let first = try FileOutput(path: url.path)
        await first.write(sampleEvent(query: "GET /first"))
        await first.close()

        let second = try FileOutput(path: url.path)
        await second.write(sampleEvent(query: "GET /second"))
        await second.close()

        let contents = try String(contentsOf: url, encoding: .utf8)
        let lines = contents.split(separator: "\n")
        #expect(lines.count == 2)
        #expect(contents.contains("/first"))
        #expect(contents.contains("/second"))
    }
}

@Suite("Elasticsearch bulk body")
struct ElasticsearchBulkTests {
    @Test("Body is action/source NDJSON pairs, one per event")
    func bulkFormat() throws {
        let events = [sampleEvent(query: "GET /a"), sampleEvent(query: "GET /b")]
        let fixedTime = Date(timeIntervalSince1970: 1_700_000_000)
        let body = try ElasticsearchBulk.body(
            for: events,
            index: "swiftbeat",
            now: fixedTime
        )
        let text = String(decoding: body, as: UTF8.self)
        // 2 events → 4 lines + a trailing newline.
        #expect(text.hasSuffix("\n"))
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        #expect(lines.count == 4)

        // Even lines are actions, odd lines are sources.
        let action0 = try JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as? [String: Any]
        let index = (action0?["index"] as? [String: Any])?["_index"] as? String
        #expect(index == "swiftbeat")

        let source0 = try JSONSerialization.jsonObject(with: Data(lines[1].utf8)) as? [String: Any]
        #expect(source0?["type"] as? String == "http")
        #expect(source0?["query"] as? String == "GET /a")
        #expect(source0?["@timestamp"] != nil)

        let source1 = try JSONSerialization.jsonObject(with: Data(lines[3].utf8)) as? [String: Any]
        #expect(source1?["query"] as? String == "GET /b")
    }

    @Test("Timestamp reflects the injected time")
    func timestampInjected() throws {
        let fixedTime = Date(timeIntervalSince1970: 1_700_000_000)
        let expected = ISO8601DateFormatter().string(from: fixedTime)
        let body = try ElasticsearchBulk.body(
            for: [sampleEvent()],
            index: "idx",
            now: fixedTime
        )
        let text = String(decoding: body, as: UTF8.self)
        #expect(text.contains(expected))
    }
}
