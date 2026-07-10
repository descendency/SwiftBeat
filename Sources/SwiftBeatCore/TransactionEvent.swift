/// Named app-layer buffers an analyzer can expose for detection. A
/// neutral core type (no dependency on the detection engine's rule
/// model); the engine maps these to its own buffer identities.
public enum TransactionField: String, Sendable, Hashable {
    case httpUri, httpMethod, httpHost, httpUserAgent, httpHeader
    case httpRequestBody, httpResponseBody, httpStatus, httpCookie
    case dnsQuery
    case tlsSni
    /// JA3 (client) / JA3S (server) fingerprints, as lowercase hex text.
    case tlsJa3, tlsJa3s
    /// Handshake facts carried for logging and policy (not rule buffers):
    /// negotiated version and cipher names, and the ALPN protocol the
    /// server selected.
    case tlsVersion, tlsCipher, tlsAlpn
    /// Leaf-certificate facts (TLS ≤ 1.2), matched by the
    /// `tls.cert_*` sticky buffers. The fingerprint is the SHA-1,
    /// colon-separated as Suricata renders it.
    case tlsCertSubject, tlsCertIssuer, tlsCertSerial, tlsCertFingerprint
    /// SSH banner versions and HASSH fingerprints, for `ssh.log` and
    /// policy (log-only, not detection buffers).
    case sshClientVersion, sshServerVersion, sshHassh, sshHasshServer
}

/// One request/response transaction observed on the wire — the core
/// output type of SwiftBeat. Phase 3 emits these for DNS; later
/// analyzers (HTTP, …) reuse the same schema with their own `type`,
/// `query`, and `response` conventions.
public struct TransactionEvent: Codable, Sendable {
    public enum Status: String, Codable, Sendable {
        /// Request and response were matched; the response was healthy.
        case ok
        /// Request and response were matched; the response indicates a
        /// protocol-level error (e.g. DNS NXDOMAIN).
        case error
        /// A request that never received a response within the timeout.
        case unanswered
        /// A response with no matching request (missed the start of the
        /// conversation, or spoofed traffic).
        case unmatched
    }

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

    /// A file carried by this transaction (an HTTP response body),
    /// hashed and type-sniffed. Excluded from Codable; `files.log`,
    /// `fileinfo` EVE, and policy consume it.
    public var file: FileInfo?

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
