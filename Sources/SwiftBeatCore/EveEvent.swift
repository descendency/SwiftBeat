import Foundation

/// A non-alert EVE JSON record — Suricata's `event_type` of `http`,
/// `dns`, `tls`, or `flow`, built from SwiftBeat's transaction and
/// connection events. Shares the same flat 5-tuple envelope Suricata
/// uses, with a nested object named after the event type.
///
/// Encoded by hand (rather than one Codable per type) so the four
/// records share the envelope and each contributes only its own object.
public struct EveEventRecord: Encodable, Sendable {
    public enum Payload: Sendable {
        case http(method: String?, host: String?, url: String?, userAgent: String?, status: Int?)
        case dns(query: String?, qtype: String?, rcode: String?, answers: [String])
        case tls(sni: String?, version: String?, cipher: String?, ja3: String?, ja3s: String?,
                 subject: String?, issuer: String?)
        case flow(state: String?, pktsToServer: Int, pktsToClient: Int,
                  bytesToServer: Int, bytesToClient: Int, history: String?)
        case fileinfo(fuid: String, mimeType: String?, size: Int, md5: String, sha256: String)
    }

    public let timestamp: String
    /// The Community ID flow hash, for cross-tool correlation.
    public let communityID: String?
    public let sourceIP: String
    public let sourcePort: UInt16?
    public let destinationIP: String
    public let destinationPort: UInt16?
    public let proto: String
    public let payload: Payload

    public var eventType: String {
        switch payload {
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .flow: "flow"
        case .fileinfo: "fileinfo"
        }
    }

    /// The application protocol, for the records that have one.
    private var appProto: String? {
        switch payload {
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .flow, .fileinfo: nil
        }
    }

    private enum CodingKeys: String, CodingKey {
        case timestamp
        case eventType = "event_type"
        case communityID = "community_id"
        case sourceIP = "src_ip"
        case sourcePort = "src_port"
        case destinationIP = "dest_ip"
        case destinationPort = "dest_port"
        case proto
        case appProto = "app_proto"
        case http, dns, tls, flow, fileinfo
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(timestamp, forKey: .timestamp)
        try c.encode(eventType, forKey: .eventType)
        try c.encodeIfPresent(communityID, forKey: .communityID)
        try c.encode(sourceIP, forKey: .sourceIP)
        try c.encodeIfPresent(sourcePort, forKey: .sourcePort)
        try c.encode(destinationIP, forKey: .destinationIP)
        try c.encodeIfPresent(destinationPort, forKey: .destinationPort)
        try c.encode(proto, forKey: .proto)
        try c.encodeIfPresent(appProto, forKey: .appProto)

        switch payload {
        case let .http(method, host, url, userAgent, status):
            var h = c.nestedContainer(keyedBy: HTTPKeys.self, forKey: .http)
            try h.encodeIfPresent(host, forKey: .hostname)
            try h.encodeIfPresent(url, forKey: .url)
            try h.encodeIfPresent(method, forKey: .httpMethod)
            try h.encodeIfPresent(userAgent, forKey: .httpUserAgent)
            try h.encodeIfPresent(status, forKey: .status)
        case let .dns(query, qtype, rcode, answers):
            var d = c.nestedContainer(keyedBy: DNSKeys.self, forKey: .dns)
            try d.encode("answer", forKey: .type)
            try d.encodeIfPresent(query, forKey: .rrname)
            try d.encodeIfPresent(qtype, forKey: .rrtype)
            try d.encodeIfPresent(rcode, forKey: .rcode)
            if !answers.isEmpty { try d.encode(answers, forKey: .answers) }
        case let .tls(sni, version, cipher, ja3, ja3s, subject, issuer):
            var t = c.nestedContainer(keyedBy: TLSKeys.self, forKey: .tls)
            try t.encodeIfPresent(sni, forKey: .sni)
            try t.encodeIfPresent(version, forKey: .version)
            try t.encodeIfPresent(cipher, forKey: .cipher)
            try t.encodeIfPresent(subject, forKey: .subject)
            try t.encodeIfPresent(issuer, forKey: .issuer)
            if let ja3 { try t.encode(["hash": ja3], forKey: .ja3) }
            if let ja3s { try t.encode(["hash": ja3s], forKey: .ja3s) }
        case let .flow(state, pktsToServer, pktsToClient, bytesToServer, bytesToClient, history):
            var f = c.nestedContainer(keyedBy: FlowKeys.self, forKey: .flow)
            try f.encode(pktsToServer, forKey: .pktsToServer)
            try f.encode(pktsToClient, forKey: .pktsToClient)
            try f.encode(bytesToServer, forKey: .bytesToServer)
            try f.encode(bytesToClient, forKey: .bytesToClient)
            try f.encodeIfPresent(state, forKey: .state)
            try f.encodeIfPresent(history, forKey: .history)
        case let .fileinfo(fuid, mimeType, size, md5, sha256):
            var f = c.nestedContainer(keyedBy: FileinfoKeys.self, forKey: .fileinfo)
            try f.encode(fuid, forKey: .fileid)
            try f.encodeIfPresent(mimeType, forKey: .mimeType)
            try f.encode(size, forKey: .size)
            try f.encode(md5, forKey: .md5)
            try f.encode(sha256, forKey: .sha256)
        }
    }

    private enum HTTPKeys: String, CodingKey {
        case hostname, url
        case httpMethod = "http_method"
        case httpUserAgent = "http_user_agent"
        case status
    }
    private enum DNSKeys: String, CodingKey {
        case type, rrname, rrtype, rcode, answers
    }
    private enum TLSKeys: String, CodingKey {
        case sni, version, cipher, subject, issuer, ja3, ja3s
    }
    private enum FlowKeys: String, CodingKey {
        case pktsToServer = "pkts_toserver"
        case pktsToClient = "pkts_toclient"
        case bytesToServer = "bytes_toserver"
        case bytesToClient = "bytes_toclient"
        case state, history
    }
    private enum FileinfoKeys: String, CodingKey {
        case fileid, size, md5, sha256
        case mimeType = "magic"
    }

    /// Suricata-style timestamp: `2026-07-09T12:00:00.000000-0400`.
    static func timestamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ"
        return formatter.string(from: date)
    }
}

extension EveEventRecord {
    /// Builds an EVE record from a transaction event, or nil for a type
    /// with no EVE mapping.
    public init?(event: TransactionEvent, date: Date) {
        let common: (Payload) -> EveEventRecord = { payload in
            EveEventRecord(
                timestamp: EveEventRecord.timestamp(date),
                communityID: EveEventRecord.communityID(for: event),
                sourceIP: event.client.address,
                sourcePort: event.client.port == 0 ? nil : event.client.port,
                destinationIP: event.server.address,
                destinationPort: event.server.port == 0 ? nil : event.server.port,
                proto: event.transport.uppercased(),
                payload: payload
            )
        }

        switch event.type {
        case "http":
            self = common(.http(
                method: event.inspectionText(.httpMethod),
                host: event.inspectionText(.httpHost),
                url: event.inspectionText(.httpUri),
                userAgent: event.inspectionText(.httpUserAgent),
                status: event.inspectionText(.httpStatus).flatMap(Int.init)
            ))
        case "dns":
            self = common(.dns(
                query: event.inspectionText(.dnsQuery) ?? event.query,
                qtype: DNSFields.queryType(fromQuerySummary: event.query),
                rcode: DNSFields.responseCode(fromResponseSummary: event.response),
                answers: event.dnsAnswers.map(\.rdata)
            ))
        case "tls":
            self = common(.tls(
                sni: event.inspectionText(.tlsSni),
                version: event.inspectionText(.tlsVersion),
                cipher: event.inspectionText(.tlsCipher),
                ja3: event.inspectionText(.tlsJa3),
                ja3s: event.inspectionText(.tlsJa3s),
                subject: event.certificates.first?.subject,
                issuer: event.certificates.first?.issuer
            ))
        default:
            return nil
        }
    }

    /// Builds an EVE `fileinfo` record from a transaction carrying a
    /// file, or nil when there is none. Suricata emits this as a record
    /// separate from the `http` one.
    public static func fileinfo(event: TransactionEvent, date: Date) -> EveEventRecord? {
        guard let file = event.file else { return nil }
        return EveEventRecord(
            timestamp: EveEventRecord.timestamp(date),
            communityID: EveEventRecord.communityID(for: event),
            sourceIP: event.client.address,
            sourcePort: event.client.port == 0 ? nil : event.client.port,
            destinationIP: event.server.address,
            destinationPort: event.server.port == 0 ? nil : event.server.port,
            proto: event.transport.uppercased(),
            payload: .fileinfo(
                fuid: file.fuid, mimeType: file.mimeType,
                size: file.totalBytes, md5: file.md5, sha256: file.sha256
            )
        )
    }

    /// Builds an EVE `flow` record from a completed connection.
    public init(connection record: ConnectionRecord) {
        self.init(
            timestamp: EveEventRecord.timestamp(Date(timeIntervalSince1970: record.ts)),
            communityID: record.communityID,
            sourceIP: record.originatorAddress,
            sourcePort: record.originatorPort == 0 ? nil : record.originatorPort,
            destinationIP: record.responderAddress,
            destinationPort: record.responderPort == 0 ? nil : record.responderPort,
            proto: record.proto.uppercased(),
            payload: .flow(
                state: record.connectionState,
                pktsToServer: record.originatorPackets,
                pktsToClient: record.responderPackets,
                bytesToServer: record.originatorIPBytes,
                bytesToClient: record.responderIPBytes,
                history: record.history.isEmpty ? nil : record.history
            )
        )
    }

    /// The Community ID for a transaction's 5-tuple (ports treated as 0
    /// when absent, e.g. for a UDP DNS transaction that carries them).
    static func communityID(for event: TransactionEvent) -> String? {
        guard let proto = CommunityID.protocolNumber(for: event.transport) else { return nil }
        return CommunityID.compute(
            proto: proto,
            sourceAddress: event.client.address, sourcePort: event.client.port,
            destinationAddress: event.server.address, destinationPort: event.server.port
        )
    }
}
