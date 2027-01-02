import SwiftFlowCore

public typealias TransactionField = SwiftFlowCore.TransactionField

/// Stable NDJSON and Elasticsearch document. Native analysis data is
/// available for matching but deliberately excluded from the wire schema.
public struct TransactionEvent: Codable, Sendable {
    public typealias Status = Transaction.Status

    /// Protocol analyzer that produced the event ("dns", later "http").
    public let type: String
    public let transport: String
    /// The requester.
    public let client: Endpoint
    public let server: Endpoint
    /// Offset from the start of the capture when the transaction began
    /// (request seen; for `.unmatched`, when the response was seen).
    public let startSeconds: Double
    /// Request → response latency; nil when there was no pairing.
    public let durationMilliseconds: Double?
    public let status: Status
    /// Analyzer-specific request rendering ("A example.com").
    public let query: String?
    /// Analyzer-specific response rendering ("NOERROR, 1 answer").
    public let response: String?
    /// Bytes client → server (includes retransmitted requests).
    public let bytesOut: Int
    /// Bytes server → client.
    public let bytesIn: Int

    /// The connection UID this transaction belongs to (Phase 13),
    /// linking it to the `conn.log` record. Nil until the analysis
    /// engine stamps it from the connection tracker.
    public var uid: String?

    /// The Community ID flow hash, carried from SwiftFlow's transaction
    /// (which computes it once from the 5-tuple). Excluded from Codable;
    /// EVE records use it for cross-tool correlation.
    public var communityID: String?

    /// App-layer buffers for detection (e.g. `.httpUri`). Excluded from
    /// Codable, so it never appears in monitoring output; populated only
    /// by analyzers that expose buffers, empty otherwise.
    public var inspectionFields: [TransactionField: [UInt8]] = [:]

    /// The server's certificate chain, leaf first (TLS ≤ 1.2 only —
    /// TLS 1.3 encrypts certificates). Excluded from Codable like
    /// `inspectionFields`; `x509.log` and policy consume it.
    public var certificates: [CertificateInfo] = []

    /// Structured DNS answers, for `dns` events with a response.
    /// Excluded from Codable like the fields above; `dns.log` and
    /// policy consume it.
    public var dnsAnswers: [DNSAnswerInfo] = []

    /// Preserve both transfer directions for policy and intel. Excluded from NDJSON.
    public var files: [FileInfo] = []
    public var file: FileInfo? {
        get { files.first { !$0.fromClient } ?? files.first }
        set { files = newValue.map { [$0] } ?? [] }
    }

    /// Questions and answers about revoked certificates. Excluded from NDJSON.
    public var ocsp: [OCSPExchange] = []

    /// What else the messages say. Excluded from NDJSON.
    public var details = ProtocolDetails()

    private enum CodingKeys: String, CodingKey {
        case type, transport, client, server, startSeconds
        case durationMilliseconds, status, query, response, bytesOut, bytesIn, uid
    }

    public init(
        type: String,
        transport: String,
        client: Endpoint,
        server: Endpoint,
        startSeconds: Double,
        durationMilliseconds: Double?,
        status: Status,
        query: String?,
        response: String?,
        bytesOut: Int,
        bytesIn: Int,
        uid: String? = nil,
        inspectionFields: [TransactionField: [UInt8]] = [:]
    ) {
        self.type = type
        self.transport = transport
        self.client = client
        self.server = server
        self.startSeconds = startSeconds
        self.durationMilliseconds = durationMilliseconds
        self.status = status
        self.query = query
        self.response = response
        self.bytesOut = bytesOut
        self.bytesIn = bytesIn
        self.uid = uid
        self.inspectionFields = inspectionFields
    }

    /// An inspection buffer decoded as UTF-8 text (for logging), or nil
    /// if the analyzer never populated it.
    public func inspectionText(_ field: TransactionField) -> String? {
        inspectionFields[field].map { String(decoding: $0, as: UTF8.self) }
    }

    public var textLine: String {
        let latency = durationMilliseconds.map {
            String(format: "%.2f ms", $0)
        } ?? "-"
        return "\(type)\t\(client) → \(server)"
            + "\t\(query ?? "-")\t\(response ?? "-")"
            + "\t\(latency)\t\(status.rawValue)"
    }
}
