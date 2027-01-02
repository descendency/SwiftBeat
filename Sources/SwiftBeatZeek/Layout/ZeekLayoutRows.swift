import Foundation
import SwiftFlowCore

// The records of the protocols with Zeek's columns. Zeek leaves a column out
// if it does not know the value, and so does this.
extension ZeekLayout {
    static func start(_ log: String, _ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = ZeekRow(log: log)
        row.setConnection(
            ts: time.start(of: transaction), uid: transaction.uid, originator: transaction.client,
            responder: transaction.server)
        return row
    }

    // MARK: HTTP

    static func http(_ transaction: Transaction, _ time: CaptureTime, depth: Int) -> ZeekRow {
        var row = start("http", transaction, time)
        let details = transaction.details
        row.set("trans_depth", depth)
        row.set("method", transaction.bufferText(.httpMethod))
        row.set("host", transaction.bufferText(.httpHost))
        row.set("uri", transaction.bufferText(.httpUri).map(unescaped))
        row.set("referrer", details["referer"].first)
        row.set("version", version(of: transaction))
        row.set("user_agent", transaction.bufferText(.httpUserAgent))
        row.set("origin", details["origin"].first)
        let (sent, received) = (transaction.files.filter(\.fromClient), transaction.files.filter { !$0.fromClient })
        row.set("request_body_len", bodyLength(sent, transaction.buffers[.httpRequestBody]))
        row.set("response_body_len", bodyLength(received, transaction.buffers[.httpResponseBody]))
        if let code = transaction.bufferText(.httpStatus).flatMap(Int.init) {
            row.set("status_code", code)
            let reason = transaction.response.map { $0.drop { $0 != " " }.dropFirst() } ?? ""
            row.set("status_msg", reason.isEmpty ? nil : String(reason))
        }
        let interim = details["interim"].last ?? transaction.bufferText(.httpStatus).flatMap { $0 == "101" ? $0 : nil }
        if let code = interim.flatMap(Int.init) {
            row.set("info_code", code)
            row.set("info_msg", code == 101 ? row["status_msg"]?.text : [100: "Continue", 102: "Processing", 103: "Early Hints"][code])
        }
        row["tags"] = .list([])
        setHeaders(transaction.bufferText(.httpHeader) ?? "", in: &row)
        set(sent, "orig", in: &row)
        set(received, "resp", in: &row)
        return row
    }

    private static func version(of transaction: Transaction) -> String? {
        switch transaction.type {
        case "http2": "2"
        case "http3": "3"
        default:
            (transaction.bufferText(.httpVersion) ?? transaction.details["version"].first ?? "HTTP/1.1")
                .split(separator: "/").last.map(String.init)
        }
    }

    /// Resolves `%41` and the like, as Zeek does. What is then not text stays escaped.
    private static func unescaped(_ uri: String) -> String {
        guard uri.utf8.contains(0x25) else { return uri }
        var (out, rest): ([UInt8], Substring.UTF8View) = ([], uri[...].utf8)
        while let byte = rest.popFirst() {
            if byte == 0x25, let code = UInt8(String(decoding: rest.prefix(2), as: UTF8.self), radix: 16), rest.count > 1 {
                out.append(code)
                rest = rest.dropFirst(2)
            } else {
                out.append(byte)
            }
        }
        return String(bytes: out, encoding: .utf8) ?? uri
    }

    private static func bodyLength(_ files: [FileObject], _ inspected: [UInt8]?) -> Int {
        files.isEmpty ? inspected?.count ?? 0 : files.reduce(0) { $0 + $1.totalBytes - ($1.missingBytes ?? 0) }
    }

    /// A proxy's headers, and who logs in. The password is never logged.
    private static func setHeaders(_ headers: String, in row: inout ZeekRow) {
        var proxied: [String] = []
        for line in headers.split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].uppercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if proxyHeaders.contains(name) { proxied.append("\(name) -> \(value)") }
            if name == "AUTHORIZATION", value.lowercased().hasPrefix("basic "),
                let data = Data(base64Encoded: value.dropFirst(6).trimmingCharacters(in: .whitespaces))
            {
                let login = String(decoding: data, as: UTF8.self)
                guard let colon = login.firstIndex(of: ":") else { continue }
                row.set("username", String(login[..<colon]))
                row.set("password", "<hidden>")
            }
        }
        row.set("proxied", list: proxied)
    }
    private static let proxyHeaders: Set<String> = [
        "FORWARDED", "X-FORWARDED-FOR", "X-FORWARDED-FROM", "CLIENT-IP", "VIA", "XROXY-CONNECTION",
        "PROXY-CONNECTION",
    ]

    private static func set(_ files: [FileObject], _ side: String, in row: inout ZeekRow) {
        row.set("\(side)_fuids", list: files.map(\.fuid))
        row.set("\(side)_filenames", list: files.compactMap(\.name))
        row.set("\(side)_mime_types", list: files.compactMap(\.mimeType))
    }

    // MARK: DNS

    static func dns(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("dns", transaction, time)
        row.set("proto", Self.transport(transaction.transport))
        row.set("rtt", seconds: transaction.latency.map(seconds))
        let isNetBIOS = transaction.server.port == 137 || transaction.client.port == 137
        let query = transaction.bufferText(.dnsQuery) ?? transaction.query
        // Zeek writes a name of NetBIOS as it is, without its last byte.
        row.set("query", isNetBIOS ? query?.components(separatedBy: "<").first : query?.lowercased())
        if let header = transaction.dnsHeader {
            row.set("trans_id", Int(header.id))
            if let value = header.queryClass {
                row.set("qclass", Int(value))
                row.set("qclass_name", classes[value] ?? "qclass-\(value)")
            }
            if let value = header.queryType {
                row.set("qtype", Int(value))
                let name = DNSSummaryFields.queryType(fromQuerySummary: transaction.query)
                row.set("qtype_name", value == 255 ? "*" : value == 32 ? "NIMLOC" : value == 33 ? "SRV" : name?.hasPrefix("TYPE") == false ? name : "query-\(value)")
            }
            if let value = header.responseCode {
                row.set("rcode", Int(value))
                row.set("rcode_name", DNSSummaryFields.responseCode(fromResponseSummary: transaction.response))
            }
            row.set("AA", header.isAuthoritative)
            row.set("TC", header.isTruncated)
            row.set("RD", header.isRecursionDesired)
            row.set("RA", header.isRecursionAvailable)
            row.set("Z", Int(header.reserved))
            row.set("opcode", Int(header.opcode))
            row.set("opcode_name", (isNetBIOS ? nameOperations : operations)[header.opcode] ?? "opcode-\(header.opcode)")
        }
        row.set("rejected", transaction.dnsHeader.map { $0.responseCode != nil && $0.recordCount == 0 } ?? false)
        if !transaction.dnsAnswers.isEmpty {
            row.set("answers", list: transaction.dnsAnswers.map(answer))
            row["TTLs"] = .intervals(transaction.dnsAnswers.map { Double($0.ttl) })
        }
        return row
    }

    /// The content of an answer in the words of Zeek.
    private static func answer(_ answer: DNSAnswer) -> String {
        let bytes = answer.bytes
        func text(_ strings: ArraySlice<UInt8>) -> String {
            strings.isEmpty ? "" : String(decoding: strings.dropFirst().prefix(Int(strings.first!)), as: UTF8.self)
        }
        switch answer.typeName {
        case "CNAME", "NS", "PTR", "DNAME": return answer.rdata.lowercased()
        case "MX", "SRV": return answer.rdata.split(separator: " ").last?.lowercased() ?? answer.rdata
        case "SOA": return answer.rdata.split(separator: " ").first?.lowercased() ?? answer.rdata
        case "TXT": return "TXT \(answer.rdata.utf8.count) \(answer.rdata)"
        case "SPF" where !bytes.isEmpty: return "SPF \(bytes[0]) \(text(bytes[...]))"
        case "DS" where bytes.count > 4: return "DS \(bytes[2]) \(bytes[3])"
        case "DNSKEY" where bytes.count > 4: return "DNSKEY \(bytes[3])"
        case "NSEC3PARAM": return "NSEC3PARAM"
        case "SSHFP" where bytes.count > 2:
            return "SSHFP: " + bytes.dropFirst(2).map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
        case "LOC" where bytes.count > 4: return "LOC:  \(bytes[1]) \(bytes[2]) \(bytes[3])"
        case "RRSIG" where bytes.count > 18:
            var (labels, rest): ([String], ArraySlice<UInt8>) = ([], bytes.dropFirst(18))
            while let size = rest.first, size > 0, size < 64, rest.count > Int(size) {
                labels.append(text(rest))
                rest = rest.dropFirst(1 + Int(size))
            }
            return "RRSIG \(Int(bytes[0]) << 8 | Int(bytes[1])) \(labels.joined(separator: ".").lowercased())"
        case "TYPE65534" where bytes.count == 5: return "BIND9 signing signal"
        default: return answer.rdata
        }
    }
    private static let classes: [UInt16: String] = [
        1: "C_INTERNET", 2: "C_CSNET", 3: "C_CHAOS", 4: "C_HESOD", 254: "C_NONE", 255: "C_ANY",
    ]
    private static let nameOperations: [UInt8: String] = [
        0: "netbios-query", 5: "netbios-registration", 6: "netbios-release", 7: "netbios-wack", 8: "netbios-refresh",
    ]
    private static let operations: [UInt8: String] = [
        0: "query", 1: "inverse-query", 2: "server-status", 4: "notify", 5: "dynamic-update", 6: "dso",
    ]

    // MARK: TLS

    static func ssl(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("ssl", transaction, time)
        let details = transaction.details
        row.set("version", transaction.bufferText(.tlsVersion).map(tlsVersion))
        row.set("cipher", transaction.bufferText(.tlsCipher))
        row.set("curve", details["group"].last)
        row.set("server_name", transaction.bufferText(.tlsSni))
        row.set("resumed", details["handshake"].contains { $0.hasPrefix("resume") })
        row.set("last_alert", details["alert"].last.map { $0.replacingOccurrences(of: " (warning)", with: "") })
        row.set("next_protocol", transaction.bufferText(.tlsAlpn))
        let history = transaction.bufferText(.tlsHistory) ?? ""
        let version = transaction.bufferText(.tlsVersion)
        let isModern = version?.hasSuffix("1.3") == true || version?.hasPrefix("0x7") == true
        let isEstablished =
            transaction.status == .ok && (isModern || history.isEmpty || history.contains("I") && history.contains("i"))
        row.set("established", isEstablished)
        row.set("ssl_history", history.isEmpty ? nil : history)
        let certificates = transaction.certificates
        row.set("cert_chain_fps", list: certificates.map(\.sha256))
        // What the client sent is not known if it sent any.
        if !certificates.isEmpty, !details["certificate"].contains("client") { row["client_cert_chain_fps"] = .list([]) }
        if let leaf = certificates.first, let name = transaction.bufferText(.tlsSni) {
            row.set("sni_matches_cert", matches(name, leaf))
        }
        return row
    }

    /// `TLS 1.2` is `TLSv12`, and `SSL 3.0` is `SSLv3`.
    static func tlsVersion(_ name: String) -> String {
        if name.hasPrefix("0x"), let number = Int(name.dropFirst(2), radix: 16) {
            return number >> 8 == 0x7F ? "TLSv13-draft\(number & 255)" : "unknown-\(number)"
        }
        let parts = name.split(separator: " ", maxSplits: 1)
        guard parts.count == 2 else { return name }
        return parts[0] + "v" + (parts[0] == "SSL" ? parts[1].prefix(1) : parts[1].filter { $0 != "." })
    }

    private static func matches(_ name: String, _ certificate: CertificateInfo) -> Bool {
        let name = name.lowercased()
        let common = certificate.extras?.subject.split(separator: ",").first { $0.hasPrefix("CN=") }?.dropFirst(3)
        return (certificate.sanDNS + [common.map(String.init)].compactMap { $0 }).contains { pattern in
            let pattern = pattern.lowercased()
            if pattern == name { return true }
            guard pattern.hasPrefix("*."), let dot = name.firstIndex(of: ".") else { return false }
            return name[dot...] == pattern.dropFirst()
        }
    }

    static func x509(_ certificate: CertificateInfo, at seconds: Double, isHost: Bool) -> ZeekRow {
        var row = ZeekRow(log: "x509")
        let extras = certificate.extras ?? CertificateInfo.Extras()
        row.set("ts", seconds: seconds)
        row.set("fingerprint", certificate.sha256)
        row.set("certificate.version", certificate.version)
        row.set("certificate.serial", certificate.serial.uppercased())
        row.set("certificate.subject", extras.subject.isEmpty ? certificate.subject : extras.subject)
        row.set("certificate.issuer", extras.issuer.isEmpty ? certificate.issuer : extras.issuer)
        row.set("certificate.not_valid_before", seconds: certificate.notBeforeSeconds)
        row.set("certificate.not_valid_after", seconds: certificate.notAfterSeconds)
        row.set(
            "certificate.key_alg", certificate.keyAlgorithm == "ecPublicKey" ? "id-ecPublicKey" : certificate.keyAlgorithm)
        row.set("certificate.sig_alg", ["1.2.840.113549.1.1.4": "md5WithRSAEncryption"][certificate.signatureAlgorithm] ?? certificate.signatureAlgorithm)
        row.set("certificate.key_type", extras.keyType)
        row.set("certificate.key_length", certificate.keyBits)
        row.set("certificate.exponent", extras.exponent)
        row.set("certificate.curve", extras.curve)
        row.set("san.dns", list: certificate.sanDNS)
        row.set("san.uri", list: extras.uris)
        row.set("san.email", list: extras.emails)
        row.set("san.ip", list: extras.addresses)
        row.set("basic_constraints.ca", certificate.isCA)
        row.set("basic_constraints.path_len", extras.pathLength)
        row.set("host_cert", isHost)
        row.set("client_cert", false)
        return row
    }

    // MARK: SSH and QUIC

    func ssh(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = Self.start("ssh", transaction, time)
        let (client, server) = (
            transaction.bufferText(.sshClientVersion), transaction.bufferText(.sshServerVersion)
        )
        // 1.99 is a server that speaks both.
        let isOld = [client, server].contains { $0?.hasPrefix("SSH-1.") == true && $0?.hasPrefix("SSH-1.99") == false }
        row.set("version", client == nil || server == nil ? nil : isOld ? 1 : 2)
        switch (local.contains(transaction.client.address), local.contains(transaction.server.address)) {
        case (true, false): row.set("direction", "OUTBOUND")
        case (false, true): row.set("direction", "INBOUND")
        default: break
        }
        row.set("client", client)
        row.set("server", server)
        let details = transaction.details
        row.set("cipher_alg", details["cipher"].first)
        row.set("mac_alg", details["mac"].first)
        row.set("compression_alg", details["compression"].first ?? (details["kex"].isEmpty ? nil : "none"))
        row.set("kex_alg", details["kex"].first)
        row.set("host_key_alg", transaction.bufferText(.sshHostKeyAlgorithm))
        row.set("host_key_fingerprint", transaction.bufferText(.sshHostKeyFingerprint))
        return row
    }

    static func quic(_ transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = start("quic", transaction, time)
        let version = transaction.bufferText(.tlsVersion)
        row.set("version", version.map { ["QUICv1": "1", "QUIC v1": "1", "QUIC v2": "quicv2", "QUICv2": "quicv2"][$0] ?? $0 })
        row.set("client_initial_dcid", transaction.bufferText(.quicInitialID))
        row.set("client_scid", transaction.bufferText(.quicClientID))
        row.set("server_scid", transaction.bufferText(.quicServerID))
        row.set("server_name", transaction.bufferText(.tlsSni))
        row.set("client_protocol", transaction.bufferText(.tlsAlpn))
        return row
    }
}
