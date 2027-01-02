import Foundation

/// The Zeek-style intel framework: a set of indicators loaded from a
/// feed file, matched against observed values (domains, addresses, JA3
/// fingerprints, file hashes) to raise `Intel::Match` notices.
///
/// Feed format is TSV — `indicator<TAB>indicator_type[<TAB>source]` —
/// with `indicator_type` one of Zeek's `Intel::DOMAIN`, `Intel::ADDR`,
/// `Intel::URL`, `Intel::SOFTWARE` (used here for JA3/HASSH), or a hash
/// type (`Intel::FILE_HASH`, `Intel::FILE_SHA256`, `Intel::FILE_MD5`).
/// A leading `#indicator` header line and comments are ignored.
public struct IntelStore: Sendable {
    public enum Kind: Sendable, Hashable {
        case domain, address, url, fingerprint, fileHash
    }

    public struct Hit: Sendable, Equatable {
        public let indicator: String
        public let kind: Kind
        public let source: String?
    }

    private var entries: [Kind: [String: String?]] = [:]

    public init() {}

    /// Matches an observed value of `kind`; domains and hashes are
    /// compared case-insensitively.
    public func match(_ value: String, kind: Kind) -> Hit? {
        let key = normalized(value, kind: kind)
        guard let source = entries[kind]?[key] else { return nil }
        return Hit(indicator: value, kind: kind, source: source)
    }

    public var count: Int { entries.values.reduce(0) { $0 + $1.count } }

    private func normalized(_ value: String, kind: Kind) -> String {
        switch kind {
        case .url, .address:
            return value
        case .domain:
            let lower = value.lowercased()
            return lower.hasSuffix(".") ? String(lower.dropLast()) : lower
        case .fingerprint, .fileHash:
            return value.lowercased()
        }
    }

    public static func parse(text: String) -> IntelStore {
        var store = IntelStore()
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let fields = line.split(separator: "\t").map { $0.trimmingCharacters(in: .whitespaces) }
            guard fields.count >= 2, let kind = kind(forType: fields[1]) else { continue }
            let source = fields.count >= 3 ? fields[2] : nil
            store.entries[kind, default: [:]][store.normalized(fields[0], kind: kind)] = source
        }
        return store
    }

    public static func load(path: String) throws -> IntelStore {
        parse(text: try String(contentsOfFile: path, encoding: .utf8))
    }

    private static func kind(forType type: String) -> Kind? {
        switch type {
        case "Intel::DOMAIN": .domain
        case "Intel::ADDR": .address
        case "Intel::URL": .url
        case "Intel::SOFTWARE", "Intel::JA3", "Intel::JA4", "Intel::JA4S", "Intel::FINGERPRINT": .fingerprint
        case "Intel::FILE_HASH", "Intel::FILE_SHA256", "Intel::FILE_MD5": .fileHash
        default: nil
        }
    }
}

extension IntelStore {
    /// Checks a network event against the feed, returning the notices its
    /// indicators raise: a DNS query name, the endpoints, a TLS JA3, or a
    /// downloaded file's hashes.
    public func notices(for event: NetworkEvent) -> [Notice] {
        switch event {
        case .packet, .weird:
            return []
        case .connection(let record):
            var out: [Notice] = []
            for address in [record.originatorAddress, record.responderAddress] {
                if let hit = match(address, kind: .address) {
                    out.append(notice(hit, ts: record.ts, uid: record.uid,
                                      connection: Notice.Connection(
                                        originatorAddress: record.originatorAddress,
                                        originatorPort: record.originatorPort ?? 0,
                                        responderAddress: record.responderAddress,
                                        responderPort: record.responderPort ?? 0, transport: record.proto.lowercased())))
                }
            }
            return out
        case .transaction(let tx, let date):
            let ts = date.timeIntervalSince1970
            var out: [Notice] = []
            func add(_ hit: Hit?) {
                guard let hit else { return }
                out.append(notice(hit, ts: ts, uid: tx.uid,
                                  connection: Notice.Connection(
                                    originatorAddress: tx.client.address, originatorPort: tx.client.port,
                                    responderAddress: tx.server.address, responderPort: tx.server.port,
                                    transport: tx.transport.lowercased())))
            }
            if tx.type == "dns", let query = tx.inspectionText(.dnsQuery) ?? tx.query {
                add(match(query, kind: .domain))
            }
            if ["http", "http2", "http3"].contains(tx.type) {
                let host = tx.inspectionText(.httpHost)
                if let host {
                    add(match(host, kind: .domain))
                }
                if let uri = tx.inspectionText(.httpUri) {
                    if let hit = match(uri, kind: .url) {
                        add(hit)
                    } else if let host, !uri.hasPrefix("http://"), !uri.hasPrefix("https://") {
                        add(match("\(host)\(uri)", kind: .url))
                    }
                }
            }
            if ["tls", "quic", "dtls"].contains(tx.type) {
                for field in [TransactionField.tlsJa4, .tlsJa4s] {
                    if let hash = tx.inspectionText(field) { add(match(hash, kind: .fingerprint)) }
                }
                if let host = tx.inspectionText(.tlsSni) {
                    add(match(host, kind: .domain))
                }
                if let ja3 = tx.inspectionText(.tlsJa3) {
                    add(match(ja3, kind: .fingerprint))
                }
                if let ja3s = tx.inspectionText(.tlsJa3s) {
                    add(match(ja3s, kind: .fingerprint))
                }
            }
            if tx.type == "ssh" {
                if let hassh = tx.inspectionText(.sshHassh) {
                    add(match(hassh, kind: .fingerprint))
                }
                if let hasshServer = tx.inspectionText(.sshHasshServer) {
                    add(match(hasshServer, kind: .fingerprint))
                }
            }
            for file in tx.files {
                let known = out.count
                for hash in [file.sha256, file.sha1, file.md5] where !hash.isEmpty { add(match(hash, kind: .fileHash)) }
                let place = [tx.inspectionText(.httpHost), tx.inspectionText(.httpUri)].compactMap { $0 }.joined()
                for index in known..<out.count {
                    out[index].file = .init(
                        fuid: file.fuid, mimeType: file.mimeType, description: place.isEmpty ? file.name : place)
                }
            }
            return out
        }
    }

    private func notice(_ hit: Hit, ts: Double, uid: String?, connection: Notice.Connection) -> Notice {
        Notice(
            ts: ts,
            note: "Intel::Match",
            message: "intel hit on \(hit.indicator)"
                + (hit.source.map { " (source: \($0))" } ?? ""),
            uid: uid,
            sourceAddress: connection.originatorAddress,
            destinationAddress: connection.responderAddress,
            connection: connection,
            subject: hit.indicator
        )
    }
}
