import Foundation

/// The forensically interesting facts of one X.509 certificate — a
/// plain value type (no SwiftPacket types) so events, logs, and policy
/// can carry certificates without importing the capture stack.
public struct CertificateInfo: Codable, Sendable, Equatable {
    /// Distinguished names rendered Zeek-style ("CN=example.com, O=…").
    public let subject: String
    public let issuer: String
    /// The serial number as lowercase hex.
    public let serial: String
    /// X.509 version (3 for v3).
    public let version: Int
    /// Validity window, as Unix timestamps.
    public let notBeforeSeconds: Double
    public let notAfterSeconds: Double
    public let keyAlgorithm: String
    public let signatureAlgorithm: String
    public let keyBits: Int?
    /// DNS entries from the subject-alternative-name extension.
    public let sanDNS: [String]
    /// SHA-1 / SHA-256 digests of the DER encoding, lowercase hex.
    public let sha1: String
    public let sha256: String
    public let isCA: Bool?
    /// Issuer == subject — self-signed or a root.
    public let isSelfIssued: Bool

    public init(
        subject: String,
        issuer: String,
        serial: String,
        version: Int,
        notBeforeSeconds: Double,
        notAfterSeconds: Double,
        keyAlgorithm: String,
        signatureAlgorithm: String,
        keyBits: Int?,
        sanDNS: [String],
        sha1: String,
        sha256: String,
        isCA: Bool?,
        isSelfIssued: Bool
    ) {
        self.subject = subject
        self.issuer = issuer
        self.serial = serial
        self.version = version
        self.notBeforeSeconds = notBeforeSeconds
        self.notAfterSeconds = notAfterSeconds
        self.keyAlgorithm = keyAlgorithm
        self.signatureAlgorithm = signatureAlgorithm
        self.keyBits = keyBits
        self.sanDNS = sanDNS
        self.sha1 = sha1
        self.sha256 = sha256
        self.isCA = isCA
        self.isSelfIssued = isSelfIssued
    }

    /// The SHA-1 fingerprint colon-separated, as Suricata's
    /// `tls.cert_fingerprint` buffer renders it.
    public var colonSeparatedSHA1: String {
        stride(from: 0, to: sha1.count, by: 2).map { offset in
            let start = sha1.index(sha1.startIndex, offsetBy: offset)
            let end = sha1.index(start, offsetBy: 2, limitedBy: sha1.endIndex) ?? sha1.endIndex
            return String(sha1[start..<end])
        }.joined(separator: ":")
    }

    /// Whether the certificate had expired at `ts` (or wasn't yet valid).
    public func isExpired(at ts: Double) -> Bool {
        ts < notBeforeSeconds || ts > notAfterSeconds
    }
}

/// A TSV cell: `nil` renders as Zeek's unset marker `-`.
private func tsv(_ value: String?) -> String { value ?? "-" }

/// One `x509.log` line — one certificate seen in a TLS handshake,
/// linked to its connection by `uid` (Zeek emits one line per chain
/// element too).
public struct X509LogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var fingerprint: String
    public var version: Int
    public var serial: String
    public var subject: String
    public var issuer: String
    public var notValidBefore: Double
    public var notValidAfter: Double
    public var keyAlgorithm: String
    public var signatureAlgorithm: String
    public var keyLength: Int?
    public var sanDNS: [String]

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case fingerprint
        case version = "certificate.version"
        case serial = "certificate.serial"
        case subject = "certificate.subject"
        case issuer = "certificate.issuer"
        case notValidBefore = "certificate.not_valid_before"
        case notValidAfter = "certificate.not_valid_after"
        case keyAlgorithm = "certificate.key_alg"
        case signatureAlgorithm = "certificate.sig_alg"
        case keyLength = "certificate.key_length"
        case sanDNS = "san.dns"
    }

    public static let logHeader = [
        "ts", "uid", "fingerprint",
        "certificate.version", "certificate.serial",
        "certificate.subject", "certificate.issuer",
        "certificate.not_valid_before", "certificate.not_valid_after",
        "certificate.key_alg", "certificate.sig_alg",
        "certificate.key_length", "san.dns",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            String(format: "%.6f", ts), tsv(uid), fingerprint,
            String(version), serial, subject, issuer,
            String(format: "%.6f", notValidBefore),
            String(format: "%.6f", notValidAfter),
            keyAlgorithm, signatureAlgorithm,
            tsv(keyLength.map(String.init)),
            sanDNS.isEmpty ? "-" : sanDNS.joined(separator: ","),
        ].joined(separator: "\t")
    }

    public init(certificate: CertificateInfo, uid: String?, date: Date) {
        ts = date.timeIntervalSince1970
        self.uid = uid
        fingerprint = certificate.sha1
        version = certificate.version
        serial = certificate.serial
        subject = certificate.subject
        issuer = certificate.issuer
        notValidBefore = certificate.notBeforeSeconds
        notValidAfter = certificate.notAfterSeconds
        keyAlgorithm = certificate.keyAlgorithm
        signatureAlgorithm = certificate.signatureAlgorithm
        keyLength = certificate.keyBits
        sanDNS = certificate.sanDNS
    }

    /// The records for a TLS transaction's certificate chain, in wire
    /// order (leaf first); empty for events without certificates.
    public static func records(event: TransactionEvent, date: Date) -> [X509LogRecord] {
        guard event.type == "tls" else { return [] }
        return event.certificates.map {
            X509LogRecord(certificate: $0, uid: event.uid, date: date)
        }
    }
}
