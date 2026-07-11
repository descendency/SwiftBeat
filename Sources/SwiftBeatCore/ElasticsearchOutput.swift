import Foundation
#if canImport(FoundationNetworking)
// On Linux, URLSession/URLRequest/HTTPURLResponse live in the separate
// FoundationNetworking module of swift-corelibs-foundation.
import FoundationNetworking
#endif

/// Builds Elasticsearch `_bulk` request bodies. Pure and injectable, so
/// the exact NDJSON wire format is unit-testable without a server.
public enum ElasticsearchBulk {
    /// Builds the NDJSON body for a batch: an action line then a source
    /// line per event, each terminated by a newline. Each source doc
    /// gets an `@timestamp` (ingest time by default) so it lands in
    /// Kibana without extra mapping.
    public static func body(
        for events: [TransactionEvent],
        index: String,
        now: Date = Date(),
        timestampFormatter: ISO8601DateFormatter = ISO8601DateFormatter()
    ) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]

        let actionLine = try JSONSerialization.data(
            withJSONObject: ["index": ["_index": index]]
        )
        let timestamp = timestampFormatter.string(from: now)

        var body = Data()
        for event in events {
            let eventData = try encoder.encode(event)
            var object = (try JSONSerialization.jsonObject(with: eventData))
                as? [String: Any] ?? [:]
            object["@timestamp"] = timestamp
            let sourceLine = try JSONSerialization.data(withJSONObject: object)

            body.append(actionLine)
            body.append(0x0A)
            body.append(sourceLine)
            body.append(0x0A)
        }
        return body
    }
}

/// Ships events to Elasticsearch via the `_bulk` API, batching to keep
/// network round-trips off the hot path. An actor: writes buffer
/// safely, and a full batch (or `close`) triggers a flush.
///
/// On failure the batch is logged to stderr and dropped — a monitor
/// prefers to keep running over blocking or growing unbounded.
public actor ElasticsearchOutput: Output {
    private let bulkURL: URL
    private let index: String
    private let batchSize: Int
    private let authorization: String?
    private let session: URLSession
    private var buffer: [TransactionEvent] = []

    /// - Parameters:
    ///   - endpoint: base URL, e.g. `http://localhost:9200`. HTTP basic
    ///     credentials in the URL (`http://user:pass@host:9200`) are
    ///     extracted into an `Authorization` header.
    ///   - index: destination index name.
    ///   - batchSize: events buffered before an automatic flush.
    public init(
        endpoint: URL,
        index: String = "swiftbeat",
        batchSize: Int = 100,
        session: URLSession = .shared
    ) {
        var components = URLComponents(url: endpoint, resolvingAgainstBaseURL: false)
        var authorization: String?
        if let user = components?.user, let password = components?.password {
            let credentials = Data("\(user):\(password)".utf8).base64EncodedString()
            authorization = "Basic \(credentials)"
            components?.user = nil
            components?.password = nil
        }
        let base = components?.url ?? endpoint
        self.bulkURL = base.appendingPathComponent("_bulk")
        self.index = index
        self.batchSize = batchSize
        self.authorization = authorization
        self.session = session
    }

    public func write(_ event: TransactionEvent) async {
        buffer.append(event)
        if buffer.count >= batchSize {
            await flush()
        }
    }

    public func flush() async {
        guard !buffer.isEmpty else { return }
        let batch = buffer
        buffer.removeAll(keepingCapacity: true)

        do {
            let body = try ElasticsearchBulk.body(for: batch, index: index)
            var request = URLRequest(url: bulkURL)
            request.httpMethod = "POST"
            request.setValue("application/x-ndjson", forHTTPHeaderField: "Content-Type")
            if let authorization {
                request.setValue(authorization, forHTTPHeaderField: "Authorization")
            }

            let (data, response) = try await session.upload(for: request, from: body)
            if let http = response as? HTTPURLResponse,
               !(200..<300).contains(http.statusCode) {
                let detail = String(data: data, encoding: .utf8)?.prefix(200) ?? ""
                writeStandardError(
                    "swiftbeat: Elasticsearch returned \(http.statusCode): \(detail)"
                )
            }
        } catch {
            writeStandardError(
                "swiftbeat: dropped \(batch.count) events (Elasticsearch error): \(error)"
            )
        }
    }

    public func close() async {
        await flush()
    }
}
