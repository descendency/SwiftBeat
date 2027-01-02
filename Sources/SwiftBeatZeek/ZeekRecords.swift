import Foundation
import SwiftFlowCore

// Zeek-style TSV renderers over SwiftFlow's neutral events. This module
// never imports SwiftPacket — the neutral boundary types are all it needs —
// and the core stays schema-agnostic (SwiftFlow doesn't know what conn.log
// looks like; this companion does).

/// Zeek's name for a transport, which is `icmp` for both IP versions.
func zeekName(_ transport: TransportProtocol) -> String {
    transport == .icmpv6 ? "icmp" : transport.name
}

/// One `conn.log` line — a completed flow with Zeek's field names and
/// semantics (ICMP type/code in the port columns, `conn_state`, history,
/// Community ID).
public struct ConnLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var proto: String
    public var service: String?
    public var duration: Double
    public var originatorBytes: Int
    public var responderBytes: Int
    public var connectionState: String
    /// Payload bytes that were sent but are not in the capture.
    public var missedBytes: Int
    public var history: String
    public var originatorPackets: Int
    public var originatorIPBytes: Int
    public var responderPackets: Int
    public var responderIPBytes: Int
    public var communityID: String?
    /// What the connection says outside of its requests, by the names of the standards.
    public var details: ProtocolDetails?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case proto, service, duration
        case originatorBytes = "orig_bytes"
        case responderBytes = "resp_bytes"
        case connectionState = "conn_state"
        case missedBytes = "missed_bytes"
        case history
        case originatorPackets = "orig_pkts"
        case originatorIPBytes = "orig_ip_bytes"
        case responderPackets = "resp_pkts"
        case responderIPBytes = "resp_ip_bytes"
        case communityID = "community_id"
        case details
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes",
        "conn_state", "missed_bytes", "history", "orig_pkts", "orig_ip_bytes",
        "resp_pkts", "resp_ip_bytes", "community_id", "details",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(verbatim: proto)
        line.add(service)
        line.add(seconds: duration)
        line.add(originatorBytes)
        line.add(responderBytes)
        line.add(verbatim: connectionState)
        line.add(missedBytes)
        line.add(verbatim: history.isEmpty ? "-" : history)
        line.add(originatorPackets)
        line.add(originatorIPBytes)
        line.add(responderPackets)
        line.add(responderIPBytes)
        line.add(communityID)
        line.add(details)
        return line.text
    }

    public init(
        ts: Double, uid: String,
        originatorAddress: String, originatorPort: UInt16,
        responderAddress: String, responderPort: UInt16,
        proto: String, service: String?, duration: Double,
        originatorBytes: Int, responderBytes: Int,
        connectionState: String, history: String,
        originatorPackets: Int, originatorIPBytes: Int,
        responderPackets: Int, responderIPBytes: Int,
        communityID: String? = nil, missedBytes: Int = 0
    ) {
        self.ts = ts
        self.uid = uid
        self.originatorAddress = originatorAddress
        self.originatorPort = originatorPort
        self.responderAddress = responderAddress
        self.responderPort = responderPort
        self.proto = proto
        self.service = service
        self.duration = duration
        self.missedBytes = missedBytes
        self.originatorBytes = originatorBytes
        self.responderBytes = responderBytes
        self.connectionState = connectionState
        self.history = history
        self.originatorPackets = originatorPackets
        self.originatorIPBytes = originatorIPBytes
        self.responderPackets = responderPackets
        self.responderIPBytes = responderIPBytes
        self.communityID = communityID
    }

    public init(flow: Flow) {
        ts = flow.start.timeIntervalSince1970
        uid = flow.uid
        originatorAddress = flow.originator.address.description
        originatorPort = flow.reportedOriginatorPort
        responderAddress = flow.responder.address.description
        responderPort = flow.reportedResponderPort
        proto = zeekName(flow.transport)
        service = flow.service
        duration = flow.duration
        // Zeek takes TCP sizes from the sequence numbers.
        originatorBytes = flow.originatorStreamBytes ?? flow.originatorBytes
        responderBytes = flow.responderStreamBytes ?? flow.responderBytes
        missedBytes = flow.missedBytes ?? 0
        connectionState = flow.state.rawValue
        history = flow.history
        originatorPackets = flow.originatorPackets
        originatorIPBytes = flow.originatorDatagramBytes ?? flow.originatorIPBytes
        responderPackets = flow.responderPackets
        responderIPBytes = flow.responderDatagramBytes ?? flow.responderIPBytes
        communityID = flow.communityID
        details = flow.details
    }
}

/// One `weird.log` line — a protocol anomaly.
public struct WeirdLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String?
    public var originatorPort: UInt16?
    public var responderAddress: String?
    public var responderPort: UInt16?
    /// The anomaly name (`bad_IP_checksum`, `decode_failure`, `content_gap`).
    public var name: String
    /// Optional extra context (the decoder's reason, the gap size, …).
    public var addl: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case name, addl
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "name", "addl",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(uid)
        line.add(originatorAddress)
        line.add(originatorPort.map(Int.init))
        line.add(responderAddress)
        line.add(responderPort.map(Int.init))
        line.add(name)
        line.add(addl)
        return line.text
    }

    public init(
        ts: Double,
        name: String,
        addl: String? = nil,
        uid: String? = nil,
        originatorAddress: String? = nil,
        originatorPort: UInt16? = nil,
        responderAddress: String? = nil,
        responderPort: UInt16? = nil
    ) {
        self.ts = ts
        self.name = name
        self.addl = addl
        self.uid = uid
        self.originatorAddress = originatorAddress
        self.originatorPort = originatorPort
        self.responderAddress = responderAddress
        self.responderPort = responderPort
    }

    public init(weird: Weird) {
        ts = weird.timestamp.timeIntervalSince1970
        uid = weird.uid
        originatorAddress = weird.source?.address.description
        originatorPort = weird.source.flatMap { $0.port == 0 ? nil : $0.port }
        responderAddress = weird.destination?.address.description
        responderPort = weird.destination.flatMap { $0.port == 0 ? nil : $0.port }
        name = weird.name
        addl = weird.detail
    }
}

/// One `files.log` line — a carved file, linked to its flow by `conn_uid`.
public struct FilesLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var fuid: String
    public var uid: String?
    public var source: String
    /// Whether the transaction's originator sent the file (Zeek `is_orig`).
    public var isOrig: Bool
    public var mimeType: String?
    /// The size of the whole file.
    public var totalBytes: Int
    /// `nil` if the hash is not known. MD5 can also be turned off.
    public var md5: String?
    public var sha256: String?
    /// The name that the protocol gives, as for an attachment or a file on a share.
    public var name: String?
    /// The bytes of the file that were not moved or not seen, if any.
    public var missingBytes: Int?

    private enum CodingKeys: String, CodingKey {
        case ts, fuid
        case uid = "conn_uid"
        case source
        case isOrig = "is_orig"
        case mimeType = "mime_type"
        case totalBytes = "total_bytes"
        case md5, sha256
        case name = "filename"
        case missingBytes = "missing_bytes"
    }

    public static let logHeader = [
        "ts", "fuid", "conn_uid", "source", "is_orig", "mime_type",
        "total_bytes", "md5", "sha256", "filename", "missing_bytes",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(verbatim: fuid)
        line.add(uid)
        line.add(verbatim: source)
        line.add(verbatim: isOrig ? "T" : "F")
        line.add(mimeType)
        line.add(totalBytes)
        line.add(md5)
        line.add(sha256)
        line.add(name)
        line.add(missingBytes)
        return line.text
    }

    public init(event: FileEvent) {
        ts = event.time.wallClock.timeIntervalSince1970
        fuid = event.file.fuid
        uid = event.uid
        source = event.file.source
        isOrig = event.file.fromClient
        mimeType = event.file.mimeType
        totalBytes = event.file.totalBytes
        md5 = event.file.md5.isEmpty ? nil : event.file.md5
        sha256 = event.file.sha256.isEmpty ? nil : event.file.sha256
        name = event.file.name
        missingBytes = event.file.missingBytes
    }
}

/// One `x509.log` line — one certificate seen in a TLS handshake, linked to
/// its connection by `uid` (Zeek emits one line per chain element too).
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
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(uid)
        line.add(verbatim: fingerprint)
        line.add(version)
        line.add(serial)
        line.add(subject)
        line.add(issuer)
        line.add(seconds: notValidBefore)
        line.add(seconds: notValidAfter)
        line.add(keyAlgorithm)
        line.add(signatureAlgorithm)
        line.add(keyLength)
        line.add(sanDNS)
        return line.text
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

    /// The records for a TLS, DTLS, QUIC or RDP transaction's certificate chain, in wire
    /// order (leaf first); empty for events without certificates.
    public static func records(transaction: Transaction, time: CaptureTime) -> [X509LogRecord] {
        guard ["tls", "dtls", "quic", "rdp"].contains(transaction.type) else { return [] }
        return transaction.certificates.map {
            X509LogRecord(certificate: $0, uid: transaction.uid, date: time.wallClock)
        }
    }
}
