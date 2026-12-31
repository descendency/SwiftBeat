import Foundation

/// A named, self-describing event: what happened, when, and a dynamic
/// record of fields addressed by name. This is the surface policies (and
/// later, scripts) subscribe to — `http_request`, `dns_request`,
/// `ssl_established`, `connection_state_remove` — rather than the coarse
/// three-case bus event.
public struct PolicyEvent: Sendable, Equatable {
    public let name: String
    public let ts: Double
    public var fields: [String: PolicyValue]

    public init(name: String, ts: Double, fields: [String: PolicyValue]) {
        self.name = name
        self.ts = ts
        self.fields = fields
    }

    public subscript(_ key: String) -> PolicyValue? { fields[key] }

    public func string(_ key: String) -> String? { fields[key]?.stringValue }
    public func int(_ key: String) -> Int? { fields[key]?.intValue }

    /// True when a field is present and not `unset`.
    public func isSet(_ key: String) -> Bool {
        guard let value = fields[key], !value.isUnset else { return false }
        return true
    }

    public var uid: String? { string("uid") }
}

/// A reified effect a handler asks the engine to perform. Handlers never
/// do I/O themselves; they return actions, so the same handler works
/// whether it came from Swift or (later) from an interpreter.
public enum Action: Sendable, Equatable {
    case notice(Notice)
    case log(stream: String, fields: [String: PolicyValue])
}

extension PolicyEvent {
    /// Normalizes a coarse bus event into zero or more semantic policy
    /// events. Raw packets carry no policy event (too high-volume, rarely
    /// meaningful); connections and app-layer transactions do.
    public static func from(_ event: NetworkEvent) -> [PolicyEvent] {
        switch event {
        case .packet, .weird:
            return []
        case .connection(let record):
            return [connectionStateRemove(record)]
        case .transaction(let transaction, let date):
            let ts = date.timeIntervalSince1970
            var events: [PolicyEvent] = []
            switch transaction.type {
            case "http", "http2": events.append(httpRequest(transaction, ts: ts))
            case "dns": events.append(dnsRequest(transaction, ts: ts))
            case "tls": events.append(sslEstablished(transaction, ts: ts))
            case "ssh": events.append(sshEstablished(transaction, ts: ts))
            default: break
            }
            // A transaction that carried a file also raises a file_hash
            // event, so a policy can flag a downloaded hash or MIME type.
            for file in transaction.files {
                events.append(fileHash(transaction, file: file, ts: ts))
            }
            return events
        }
    }

    private static func endpointFields(
        client: Endpoint, server: Endpoint
    ) -> [String: PolicyValue] {
        [
            "id.orig_h": .address(client.address),
            "id.orig_p": .port(client.port),
            "id.resp_h": .address(server.address),
            "id.resp_p": .port(server.port),
        ]
    }

    private static func connectionStateRemove(_ record: ConnectionRecord) -> PolicyEvent {
        PolicyEvent(name: "connection_state_remove", ts: record.ts, fields: [
            "uid": .string(record.uid),
            "id.orig_h": .address(record.originatorAddress),
            "id.orig_p": .port(record.originatorPort),
            "id.resp_h": .address(record.responderAddress),
            "id.resp_p": .port(record.responderPort),
            "proto": .string(record.proto),
            "service": record.service.map(PolicyValue.string) ?? .unset,
            "duration": .interval(record.duration),
            "orig_bytes": .count(record.originatorBytes),
            "resp_bytes": .count(record.responderBytes),
            "conn_state": .string(record.connectionState),
            "history": .string(record.history),
        ])
    }

    private static func httpRequest(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["method"] = event.inspectionText(.httpMethod).map(PolicyValue.string) ?? .unset
        fields["host"] = event.inspectionText(.httpHost).map(PolicyValue.string) ?? .unset
        fields["uri"] = event.inspectionText(.httpUri).map(PolicyValue.string) ?? .unset
        fields["user_agent"] = event.inspectionText(.httpUserAgent).map(PolicyValue.string) ?? .unset
        fields["status_code"] = event.inspectionText(.httpStatus).flatMap(Int.init).map(PolicyValue.count) ?? .unset
        return PolicyEvent(name: "http_request", ts: ts, fields: fields)
    }

    private static func dnsRequest(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["proto"] = .string(event.transport)
        let query = event.inspectionText(.dnsQuery) ?? event.query
        fields["query"] = query.map(PolicyValue.string) ?? .unset
        fields["qtype"] = DNSFields.queryType(fromQuerySummary: event.query).map(PolicyValue.string) ?? .unset
        fields["rcode"] = DNSFields.responseCode(fromResponseSummary: event.response).map(PolicyValue.string) ?? .unset
        fields["answers"] = DNSFields.answerCount(fromResponseSummary: event.response).map(PolicyValue.count) ?? .unset
        // The answer rdata, comma-joined ("93.184.216.34,alias.example"),
        // so a policy can `contains`-match resolved addresses or targets.
        fields["answer_rdata"] = event.dnsAnswers.isEmpty
            ? .unset
            : .string(event.dnsAnswers.map(\.rdata).joined(separator: ","))
        return PolicyEvent(name: "dns_request", ts: ts, fields: fields)
    }

    private static func fileHash(_ event: TransactionEvent, file: FileInfo, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["is_orig"] = .bool(file.fromClient)
        fields["fuid"] = .string(file.fuid)
        fields["source"] = .string(file.source)
        fields["mime_type"] = file.mimeType.map(PolicyValue.string) ?? .unset
        fields["total_bytes"] = .count(file.totalBytes)
        fields["md5"] = .string(file.md5)
        fields["sha256"] = .string(file.sha256)
        return PolicyEvent(name: "file_hash", ts: ts, fields: fields)
    }

    private static func sslEstablished(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["server_name"] = event.inspectionText(.tlsSni).map(PolicyValue.string) ?? .unset
        fields["ja4"] = event.inspectionText(.tlsJa4).map(PolicyValue.string) ?? .unset
        fields["ja4s"] = event.inspectionText(.tlsJa4s).map(PolicyValue.string) ?? .unset
        fields["ja3"] = event.inspectionText(.tlsJa3).map(PolicyValue.string) ?? .unset
        fields["ja3s"] = event.inspectionText(.tlsJa3s).map(PolicyValue.string) ?? .unset
        fields["next_protocol"] = event.inspectionText(.tlsAlpn).map(PolicyValue.string) ?? .unset
        // Typed fields from the analyzer, with the rendered
        // "version, cipher" response as a fallback for older events.
        var version = event.inspectionText(.tlsVersion)
        var cipher = event.inspectionText(.tlsCipher)
        if version == nil || cipher == nil, event.status != .error,
           let response = event.response, response.contains(", ") {
            let parts = response.components(separatedBy: ", ")
            version = version ?? parts.first
            cipher = cipher ?? (parts.count > 1 ? parts[1] : nil)
        }
        fields["version"] = version.map(PolicyValue.string) ?? .unset
        fields["cipher"] = cipher.map(PolicyValue.string) ?? .unset
        // Leaf-certificate facts (TLS ≤ 1.2 — encrypted in 1.3, unset).
        if let leaf = event.certificates.first {
            fields["cert_subject"] = .string(leaf.subject)
            fields["cert_issuer"] = .string(leaf.issuer)
            fields["cert_fingerprint"] = .string(leaf.sha1)
            fields["self_signed"] = .bool(leaf.isSelfIssued)
            fields["cert_expired"] = .bool(leaf.isExpired(at: ts))
            fields["cert_chain_len"] = .count(event.certificates.count)
        } else {
            fields["cert_subject"] = .unset
            fields["cert_issuer"] = .unset
            fields["cert_fingerprint"] = .unset
            fields["self_signed"] = .unset
            fields["cert_expired"] = .unset
            fields["cert_chain_len"] = .unset
        }
        return PolicyEvent(name: "ssl_established", ts: ts, fields: fields)
    }

    private static func sshEstablished(_ event: TransactionEvent, ts: Double) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        fields["uid"] = event.uid.map(PolicyValue.string) ?? .unset
        fields["client"] = event.inspectionText(.sshClientVersion).map(PolicyValue.string) ?? .unset
        fields["server"] = event.inspectionText(.sshServerVersion).map(PolicyValue.string) ?? .unset
        fields["hassh"] = event.inspectionText(.sshHassh).map(PolicyValue.string) ?? .unset
        fields["hassh_server"] = event.inspectionText(.sshHasshServer).map(PolicyValue.string) ?? .unset
        return PolicyEvent(name: "ssh_established", ts: ts, fields: fields)
    }
}
