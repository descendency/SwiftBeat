import Foundation

/// A rule that could not be parsed, with enough context to fix it.
public struct RuleParseError: Error, Equatable, Sendable {
    public let line: Int
    public let reason: String
    public let snippet: String
}

/// Internal failure type thrown during parsing; surfaced to callers as
/// a `RuleParseError` with line context by `RuleSet`.
enum RuleParseFailure: Error, Equatable {
    case missingOptions
    case unbalancedParentheses
    case headerFieldCount(Int)
    case unknownAction(String)
    case badAddress(String)
    case badPort(String)
    case badDirection(String)
    case unterminatedQuote
    case badContent(String)
    case missingValue(String)
    case missingSID

    var reason: String {
        switch self {
        case .missingOptions: "rule has no options in parentheses"
        case .unbalancedParentheses: "unbalanced parentheses"
        case .headerFieldCount(let n): "expected 7 header fields, found \(n)"
        case .unknownAction(let a): "unknown action '\(a)'"
        case .badAddress(let a): "invalid address '\(a)'"
        case .badPort(let p): "invalid port '\(p)'"
        case .badDirection(let d): "invalid direction '\(d)'"
        case .unterminatedQuote: "unterminated quote in options"
        case .badContent(let m): "invalid content (\(m))"
        case .missingValue(let k): "option '\(k)' requires a value"
        case .missingSID: "rule is missing a sid"
        }
    }
}

/// Parses a single rule line into a `Rule`.
public enum RuleParser {
    /// Option keywords this parser interprets (as opposed to preserving
    /// as `.unsupported`). Useful for coverage reporting.
    public static let interpretedKeywords: Set<String> = [
        "sid", "rev", "msg", "classtype", "priority", "reference", "metadata",
        "content", "nocase", "depth", "offset", "distance", "within",
        "startswith", "endswith", "bsize",
        "fast_pattern", "flow", "uricontent",
        "threshold", "detection_filter",
        "itype", "icode",
        "dsize", "ttl", "flags", "tcp.flags", "urilen", "pcre",
        "flowbits", "flowint", "dataset", "datarep",
        "http.uri", "http.method", "http.host", "http.header",
        "http.user_agent", "http.request_body", "http.response_body",
        "http.stat_code", "http.cookie", "dns.query", "tls.sni",
        "http_uri", "http_method", "http_host", "http_header",
        "http_user_agent", "http_client_body", "http_server_body",
        "http_stat_code", "http_cookie", "http_raw_uri",
        "ja3.hash", "ja3s.hash",
        "tls.cert_subject", "tls.cert_issuer",
        "tls.cert_serial", "tls.cert_fingerprint",
        "pkt_data", "file_data",
    ]

    public static func parse(_ line: String, lineNumber: Int = 0) throws -> Rule {
        guard let open = line.firstIndex(of: "(") else {
            throw RuleParseFailure.missingOptions
        }
        guard let close = line.lastIndex(of: ")"), close > open else {
            throw RuleParseFailure.unbalancedParentheses
        }

        let header = try parseHeader(line[line.startIndex..<open])
        let body = line[line.index(after: open)..<close]

        var builder = OptionBuilder()
        for token in tokenizeOptions(body) {
            try builder.consume(token)
        }
        guard let sid = builder.sid else { throw RuleParseFailure.missingSID }

        let meta = RuleMeta(
            sid: sid,
            rev: builder.rev ?? 1,
            message: builder.message,
            classtype: builder.classtype,
            priority: builder.priority,
            references: builder.references,
            metadata: builder.metadata
        )
        return Rule(
            header: header,
            meta: meta,
            matchers: builder.matchers,
            optionKeywords: builder.keywords,
            raw: String(line),
            line: lineNumber
        )
    }

    // MARK: Header

    static func parseHeader(_ text: Substring) throws -> RuleHeader {
        let fields = splitHeaderFields(text)
        guard fields.count == 7 else {
            throw RuleParseFailure.headerFieldCount(fields.count)
        }
        guard let action = RuleAction(token: fields[0]) else {
            throw RuleParseFailure.unknownAction(fields[0])
        }
        return RuleHeader(
            action: action,
            proto: RuleProtocol(token: fields[1]),
            source: try parseAddress(fields[2]),
            sourcePort: try parsePort(fields[3]),
            direction: try parseDirection(fields[4]),
            destination: try parseAddress(fields[5]),
            destinationPort: try parsePort(fields[6])
        )
    }

    /// Splits the rule header on whitespace outside `[...]` lists so
    /// `[10.0.0.0/8, 192.168.0.0/16]` stays a single field.
    static func splitHeaderFields(_ text: Substring) -> [String] {
        var fields: [String] = []
        var current = ""
        var depth = 0
        for ch in text {
            if ch == "[" {
                depth += 1
                current.append(ch)
            } else if ch == "]" {
                depth = max(0, depth - 1)
                current.append(ch)
            } else if (ch == " " || ch == "\t"), depth == 0 {
                if !current.isEmpty {
                    fields.append(current)
                    current = ""
                }
            } else {
                current.append(ch)
            }
        }
        if !current.isEmpty { fields.append(current) }
        return fields
    }

    static func parseDirection(_ token: String) throws -> Direction {
        switch token {
        case "->": .toDestination
        case "<>": .bidirectional
        default: throw RuleParseFailure.badDirection(token)
        }
    }

    static func parseAddress(_ token: String) throws -> AddressSpec {
        let t = token.trimmingCharacters(in: .whitespaces)
        if t == "any" { return .any }
        if t.hasPrefix("!") { return .negated(try parseAddress(String(t.dropFirst()))) }
        if t.hasPrefix("["), t.hasSuffix("]") {
            let parts = splitTopLevel(t.dropFirst().dropLast(), separator: ",")
            guard !parts.isEmpty else { throw RuleParseFailure.badAddress(t) }
            return .list(try parts.map(parseAddress))
        }
        if t.hasPrefix("$") { return .variable(t) }
        if t.contains(":") { return .ipv6(t) }
        if let net = IPv4Network(t) { return .ipv4(net) }
        throw RuleParseFailure.badAddress(t)
    }

    static func parsePort(_ token: String) throws -> PortSpec {
        let t = token.trimmingCharacters(in: .whitespaces)
        if t == "any" { return .any }
        if t.hasPrefix("!") { return .negated(try parsePort(String(t.dropFirst()))) }
        if t.hasPrefix("["), t.hasSuffix("]") {
            let parts = splitTopLevel(t.dropFirst().dropLast(), separator: ",")
            guard !parts.isEmpty else { throw RuleParseFailure.badPort(t) }
            return .list(try parts.map(parsePort))
        }
        if t.hasPrefix("$") { return .variable(t) }
        if t.contains(":") {
            let bits = t.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            let loText = String(bits[0])
            let hiText = bits.count > 1 ? String(bits[1]) : ""
            let lower = loText.isEmpty ? nil : UInt16(loText)
            let upper = hiText.isEmpty ? nil : UInt16(hiText)
            if !loText.isEmpty && lower == nil { throw RuleParseFailure.badPort(t) }
            if !hiText.isEmpty && upper == nil { throw RuleParseFailure.badPort(t) }
            return .range(lower: lower, upper: upper)
        }
        guard let port = UInt16(t) else { throw RuleParseFailure.badPort(t) }
        return .single(port)
    }

    /// Splits on `separator` at bracket depth 0, so nested `[a,[b,c]]`
    /// lists stay intact.
    static func splitTopLevel(_ text: Substring, separator: Character) -> [String] {
        var result: [String] = []
        var current = ""
        var depth = 0
        for ch in text {
            if ch == "[" { depth += 1; current.append(ch) }
            else if ch == "]" { depth -= 1; current.append(ch) }
            else if ch == separator, depth == 0 {
                result.append(current); current = ""
            } else { current.append(ch) }
        }
        result.append(current)
        return result
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    // MARK: Options tokenizer

    /// Splits the options body into individual `keyword[:value]` tokens
    /// at semicolons that are not backslash-escaped.
    ///
    /// Suricata requires literal semicolons inside values to be written
    /// `\;`, so splitting on unescaped `;` is sufficient and correct —
    /// and, unlike quote-tracking, it isn't derailed by a `msg` that
    /// contains an unescaped `"` (which a few real rules do). A
    /// backslash escapes the following character, so `\;` stays in the
    /// value and `\\` is a literal backslash followed by a live `;`.
    static func tokenizeOptions(_ body: Substring) -> [String] {
        var tokens: [String] = []
        var current = ""
        let chars = Array(body)
        var i = 0

        while i < chars.count {
            let c = chars[i]
            if c == "\\", i + 1 < chars.count {
                current.append(c)
                current.append(chars[i + 1])
                i += 2
                continue
            }
            if c == ";" {
                let trimmed = current.trimmingCharacters(in: .whitespaces)
                if !trimmed.isEmpty { tokens.append(trimmed) }
                current = ""
                i += 1
                continue
            }
            current.append(c)
            i += 1
        }
        let trailing = current.trimmingCharacters(in: .whitespaces)
        if !trailing.isEmpty { tokens.append(trailing) }
        return tokens
    }
}

/// Accumulates parsed options into meta fields and an ordered matcher
/// list, folding content modifiers and buffer selectors into the
/// appropriate `ContentMatch`.
private struct OptionBuilder {
    var sid: Int?
    var rev: Int?
    var message: String?
    var classtype: String?
    var priority: Int?
    var references: [String] = []
    var metadata: [String] = []

    var matchers: [Matcher] = []
    var keywords: [String] = []

    private var currentBuffer: BufferKind = .payload
    private var lastContentIndex: Int?

    mutating func consume(_ token: String) throws {
        let (keyword, value) = Self.split(token)
        keywords.append(keyword)

        switch keyword {
        case "sid": sid = value.flatMap { Int($0) }
        case "rev": rev = value.flatMap { Int($0) }
        case "msg": message = value.map(Self.unquote)
        case "classtype": classtype = value
        case "priority": priority = value.flatMap { Int($0) }
        case "reference": if let value { references.append(value) }
        case "metadata":
            if let value {
                metadata.append(contentsOf: value.split(separator: ",").map {
                    $0.trimmingCharacters(in: .whitespaces)
                })
            }

        case "content":
            guard let value else { throw RuleParseFailure.missingValue("content") }
            try appendContent(value, buffer: currentBuffer)
        case "uricontent":
            guard let value else { throw RuleParseFailure.missingValue("uricontent") }
            try appendContent(value, buffer: .httpUri)

        case "nocase": modifyLastContent { $0.nocase = true }
        case "depth": if let n = value.flatMap({ Int($0) }) { modifyLastContent { $0.depth = n } }
        case "offset": if let n = value.flatMap({ Int($0) }) { modifyLastContent { $0.offset = n } }
        case "distance": if let n = value.flatMap({ Int($0) }) { modifyLastContent { $0.distance = n } }
        case "within": if let n = value.flatMap({ Int($0) }) { modifyLastContent { $0.within = n } }
        // As in Suricata, `startswith` excludes the other ways to say where.
        case "startswith", "endswith":
            guard let content = lastContent, value == nil,
                keyword == "endswith" || !content.hasPosition
            else {
                matchers.append(.unsupported(keyword: keyword, value: value))
                break
            }
            modifyLastContent {
                if keyword == "startswith" { $0.startsWith = true } else { $0.endsWith = true }
            }
        case "fast_pattern": modifyLastContent { $0.fastPattern = true }

        case "flow":
            let parts = (value ?? "").split(separator: ",").map(String.init)
            matchers.append(.flow(FlowSpec(raw: parts)))

        case "threshold":
            matchers.append(.threshold(Self.parseThreshold(value, detectionFilter: false)))
        case "detection_filter":
            matchers.append(.threshold(Self.parseThreshold(value, detectionFilter: true)))

        // ICMP type/code tests. An unparseable value falls back to
        // `unsupported`, deferring the rule instead of half-enforcing it.
        case "itype", "icode":
            if let test = value.flatMap(NumericTest.init) {
                matchers.append(keyword == "itype" ? .icmpType(test) : .icmpCode(test))
            } else {
                matchers.append(.unsupported(keyword: keyword, value: value))
            }

        // Numeric packet/buffer tests (Phase 24). Each defers on an
        // unparseable value rather than being silently ignored.
        case "dsize":
            append(value.flatMap(NumericTest.init).map(Matcher.dsize), else: keyword, value)
        case "ttl":
            append(value.flatMap(NumericTest.init).map(Matcher.ipTTL), else: keyword, value)
        case "flags", "tcp.flags":
            append(value.flatMap(TCPFlagSpec.init).map(Matcher.tcpFlags), else: keyword, value)
        case "urilen":
            // Grammar: <numeric-test>[,norm|,raw]; the buffer suffix is
            // informational for us — we test the length of http.uri.
            let numeric = value.map { $0.split(separator: ",").first.map(String.init) ?? $0 }
            let test = numeric.flatMap(NumericTest.init)
            append(test.map { Matcher.bufferLength(.httpUri, $0) }, else: keyword, value)
        case "bsize":
            // The size of a buffer. The payload of a packet has `dsize`.
            let test = currentBuffer == .payload ? nil : value.flatMap(NumericTest.init)
            append(test.map { Matcher.bufferLength(currentBuffer, $0) }, else: keyword, value)
        case "pcre":
            let pattern = value.flatMap { PCREPattern.parse($0, currentBuffer: currentBuffer) }
            append(pattern.map(Matcher.pcre), else: keyword, value)
        case "flowbits":
            append(value.flatMap(FlowbitCommand.init).map(Matcher.flowbit), else: keyword, value)
        case "flowint":
            append(value.flatMap(FlowintCommand.init).map(Matcher.flowint), else: keyword, value)
        case "dataset":
            let command = value.flatMap { DatasetCommand.parse($0, currentBuffer: currentBuffer) }
            append(command.map(Matcher.dataset), else: keyword, value)
        case "datarep":
            let command = value.flatMap { DatarepCommand.parse($0, currentBuffer: currentBuffer) }
            append(command.map(Matcher.datarep), else: keyword, value)

        case "pkt_data": currentBuffer = .payload
        case "file_data": currentBuffer = .unknown("file_data")

        default:
            if value == nil, keyword.contains(".") {
                // Dotted keyword with no value: a modern sticky buffer.
                currentBuffer = Self.stickyBuffer(keyword)
            } else if let legacy = Self.legacyModifierBuffer(keyword) {
                // Underscore keyword: a legacy modifier on the last content.
                modifyLastContent { $0.buffer = legacy }
            } else {
                matchers.append(.unsupported(keyword: keyword, value: value))
            }
        }
    }

    /// Appends `matcher` if it parsed, else preserves the keyword as
    /// `unsupported` so the rule defers instead of half-enforcing.
    private mutating func append(_ matcher: Matcher?, else keyword: String, _ value: String?) {
        matchers.append(matcher ?? .unsupported(keyword: keyword, value: value))
    }

    private mutating func appendContent(_ value: String, buffer: BufferKind) throws {
        var negated = false
        var text = value.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("!") {
            negated = true
            text = String(text.dropFirst()).trimmingCharacters(in: .whitespaces)
        }
        guard text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 else {
            throw RuleParseFailure.badContent("content must be quoted")
        }
        let inner = String(text.dropFirst().dropLast())
        let bytes = try ContentDecoder.decode(inner)
        matchers.append(.content(ContentMatch(buffer: buffer, pattern: bytes, negated: negated)))
        lastContentIndex = matchers.count - 1
    }

    private var lastContent: ContentMatch? {
        guard let index = lastContentIndex, case let .content(match) = matchers[index] else { return nil }
        return match
    }

    private mutating func modifyLastContent(_ transform: (inout ContentMatch) -> Void) {
        guard let index = lastContentIndex, case var .content(match) = matchers[index] else {
            return
        }
        transform(&match)
        matchers[index] = .content(match)
    }

    /// Splits a token into keyword and optional value at the first colon.
    static func split(_ token: String) -> (keyword: String, value: String?) {
        guard let colon = token.firstIndex(of: ":") else {
            return (token.trimmingCharacters(in: .whitespaces), nil)
        }
        let keyword = String(token[..<colon]).trimmingCharacters(in: .whitespaces)
        let value = String(token[token.index(after: colon)...])
            .trimmingCharacters(in: .whitespaces)
        return (keyword, value.isEmpty ? nil : value)
    }

    /// Strips surrounding quotes and unescapes a `msg`-style value.
    static func unquote(_ value: String) -> String {
        var text = value.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 {
            text = String(text.dropFirst().dropLast())
        }
        return text
            .replacingOccurrences(of: "\\\"", with: "\"")
            .replacingOccurrences(of: "\\;", with: ";")
            .replacingOccurrences(of: "\\:", with: ":")
            .replacingOccurrences(of: "\\\\", with: "\\")
    }

    /// Parses a `threshold:`/`detection_filter:` value like
    /// `type limit, track by_src, count 5, seconds 60`. Unknown or
    /// missing fields fall back to sensible defaults so a rule still
    /// loads (and, being interpreted, is enforced rather than deferred).
    static func parseThreshold(_ value: String?, detectionFilter: Bool) -> ThresholdSpec {
        var kind: ThresholdSpec.Kind = detectionFilter ? .detectionFilter : .limit
        var track: ThresholdSpec.Track = .byRule
        var count = 1
        var seconds = 0

        for part in (value ?? "").split(separator: ",") {
            let tokens = part.split(separator: " ", omittingEmptySubsequences: true).map { String($0).lowercased() }
            guard tokens.count >= 2 else { continue }
            let field = tokens[0]
            let raw = tokens[1]
            switch field {
            case "type" where !detectionFilter:
                switch raw {
                case "limit": kind = .limit
                case "threshold": kind = .threshold
                case "both": kind = .both
                default: break
                }
            case "track":
                switch raw {
                case "by_src": track = .bySrc
                case "by_dst": track = .byDst
                case "by_rule": track = .byRule
                case "by_flow": track = .byFlow
                default: break
                }
            case "count": count = Int(raw) ?? count
            case "seconds": seconds = Int(raw) ?? seconds
            default: break
            }
        }
        return ThresholdSpec(kind: kind, track: track, count: count, seconds: seconds)
    }

    static func stickyBuffer(_ keyword: String) -> BufferKind {
        switch keyword {
        case "http.uri", "http.uri.raw": .httpUri
        case "http.method": .httpMethod
        case "http.host": .httpHost
        case "http.header": .httpHeader
        case "http.user_agent": .httpUserAgent
        case "http.request_body": .httpRequestBody
        case "http.response_body": .httpResponseBody
        case "http.stat_code": .httpStatus
        case "http.cookie": .httpCookie
        case "dns.query": .dnsQuery
        case "tls.sni": .tlsSni
        case "ja4.hash": .ja4Hash
        case "ja4s.hash": .ja4sHash
        case "ja3.hash": .ja3Hash
        case "ja3s.hash": .ja3sHash
        case "tls.cert_subject": .certSubject
        case "tls.cert_issuer": .certIssuer
        case "tls.cert_serial": .certSerial
        case "tls.cert_fingerprint": .certFingerprint
        case "ssh.proto": .sshProto
        case "ssh.software": .sshSoftware
        case "ssh.hassh": .sshHassh
        case "ssh.hassh.server": .sshHasshServer
        case "smb.share": .smbShare
        default: .unknown(keyword)
        }
    }

    static func legacyModifierBuffer(_ keyword: String) -> BufferKind? {
        switch keyword {
        case "http_uri", "http_raw_uri": .httpUri
        case "http_method": .httpMethod
        case "http_host": .httpHost
        case "http_header": .httpHeader
        case "http_user_agent": .httpUserAgent
        case "http_client_body": .httpRequestBody
        case "http_server_body": .httpResponseBody
        case "http_stat_code": .httpStatus
        case "http_cookie": .httpCookie
        default: nil
        }
    }
}
