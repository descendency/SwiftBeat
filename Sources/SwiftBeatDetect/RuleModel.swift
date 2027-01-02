import Foundation
import SwiftBeatCore

// ─────────────────────────────────────────────────────────────────────
// Typed model for a subset of Suricata/Snort rule syntax. Phase 7
// parses and represents; later phases match these against traffic.
// ─────────────────────────────────────────────────────────────────────

/// The disposition when a rule matches.
public enum RuleAction: String, Equatable, Sendable {
    case alert, pass, drop, reject
    case rejectSrc = "rejectsrc"
    case rejectDst = "rejectdst"
    case rejectBoth = "rejectboth"

    init?(token: String) {
        self.init(rawValue: token.lowercased())
    }
}

/// The rule's protocol field. Transport/network protocols and the
/// app-layer protocols with many buffers are typed; anything else is kept
/// by name, so unfamiliar rules still parse. `isSupported` tells which of
/// those names SwiftBeat can recognize in traffic.
public enum RuleProtocol: Equatable, Sendable {
    case tcp, udp, icmp, ip
    case http, dns, tls
    case other(String)

    init(token: String) {
        switch token.lowercased() {
        case "tcp": self = .tcp
        case "udp": self = .udp
        case "icmp", "icmpv4", "icmpv6": self = .icmp
        case "ip": self = .ip
        case "http", "http2", "http3": self = .http
        case "dns": self = .dns
        case "tls", "ssl": self = .tls
        // Names of the same protocol in logs and in Zeek.
        case "kerberos": self = .other("krb5")
        case "postgresql", "postgres": self = .other("pgsql")
        default: self = .other(token.lowercased())
        }
    }

    public var name: String {
        switch self {
        case .tcp: "tcp"
        case .udp: "udp"
        case .icmp: "icmp"
        case .ip: "ip"
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .other(let name): name
        }
    }

    /// True for app-layer protocols matched on transactions rather than
    /// raw packets.
    public var isApplicationLayer: Bool {
        switch self {
        case .http, .dns, .tls: true
        case .other: isSupported
        default: false
        }
    }

    /// False for protocols that nothing recognizes, such as `doh2`. Their
    /// rules cannot match.
    public var isSupported: Bool {
        if case .other(let name) = self { return Self.analyzed.contains(name) }
        return true
    }

    /// The protocols without a case of their own that SwiftFlow analyzes.
    private static let analyzed: Set<String> = [
        "ssh", "smb", "smtp", "imap", "pop3", "ftp", "ftp-data", "ldap", "krb5", "mysql", "pgsql", "redis",
        "sip", "dhcp", "ntp", "syslog", "coap", "modbus", "dnp3", "bgp", "tacacs", "websocket", "quic", "dtls",
        "radius", "snmp", "ntlm",
        "mqtt", "rfb", "irc", "irc-dcc-data", "xmpp",
        "rdp", "rdpeudp",
        "telnet", "rlogin", "rsh", "portmapper", "mount", "nfs", "rpc",
        "netbios", "ident", "finger", "bittorrent", "bittorrent-tracker", "gnutella", "ncp",
    ]

    /// The protocol of an analyzer's event, `nil` if no rule can name it.
    init?(eventType: String) {
        switch eventType {
        case "http", "http2", "http3": self = .http
        case "dns": self = .dns
        case "tls": self = .tls
        case "ssh-auth", "ssh-channel", "ssh-forward", "sftp": self = .other("ssh")
        default:
            guard Self.analyzed.contains(eventType) else { return nil }
            self = .other(eventType)
        }
    }
}

/// An IPv4 network (address + prefix), with containment for later
/// matching. IPv6 is preserved verbatim in `AddressSpec` for now.
public struct IPv4Network: Equatable, Sendable {
    public let address: UInt32   // network address, host bits masked off
    public let prefixLength: Int // 0...32

    public init?(_ text: String) {
        let parts = text.split(separator: "/", maxSplits: 1)
        guard let raw = Self.parse(String(parts[0])) else { return nil }
        let prefix: Int
        if parts.count == 2 {
            guard let p = Int(parts[1]), (0...32).contains(p) else { return nil }
            prefix = p
        } else {
            prefix = 32
        }
        self.prefixLength = prefix
        self.address = raw & Self.mask(prefix)
    }

    public func contains(_ ip: UInt32) -> Bool {
        (ip & Self.mask(prefixLength)) == address
    }

    static func mask(_ prefix: Int) -> UInt32 {
        prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix)
    }

    static func parse(_ dotted: String) -> UInt32? {
        let octets = dotted.split(separator: ".", omittingEmptySubsequences: false)
        guard octets.count == 4 else { return nil }
        var value: UInt32 = 0
        for octet in octets {
            guard let byte = UInt8(octet) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        return value
    }
}

/// An address field: `any`, a variable (`$HOME_NET`), an IPv4 network,
/// raw IPv6, a bracketed list, or a negation.
public indirect enum AddressSpec: Equatable, Sendable {
    case any
    case variable(String)
    case ipv4(IPv4Network)
    case ipv6(String)
    case list([AddressSpec])
    case negated(AddressSpec)
}

/// A port field: `any`, a variable, a single port, a range (`1024:`,
/// `:80`, `80:443`), a list, or a negation.
public indirect enum PortSpec: Equatable, Sendable {
    case any
    case variable(String)
    case single(UInt16)
    case range(lower: UInt16?, upper: UInt16?)
    case list([PortSpec])
    case negated(PortSpec)
}

/// Rule direction. Suricata supports source→destination and
/// bidirectional; it has no right-to-left form.
public enum Direction: Equatable, Sendable {
    case toDestination    // ->
    case bidirectional    // <>
}

/// The rule header: everything before the options parenthesis.
public struct RuleHeader: Equatable, Sendable {
    public let action: RuleAction
    public let proto: RuleProtocol
    public let source: AddressSpec
    public let sourcePort: PortSpec
    public let direction: Direction
    public let destination: AddressSpec
    public let destinationPort: PortSpec
}

/// The inspection buffer a content match applies to. Maps sticky
/// buffers (and legacy content modifiers) to the fields SwiftBeat
/// already extracts; unrecognized buffers are preserved by name.
public enum BufferKind: Hashable, Sendable {
    case payload
    case httpUri, httpMethod, httpHost, httpHeader, httpUserAgent
    case httpRequestBody, httpResponseBody, httpStatus, httpCookie
    case dnsQuery
    case tlsSni
    /// `ja3.hash` / `ja3s.hash` — TLS fingerprints as hex text.
    case ja3Hash, ja3sHash, ja4Hash, ja4sHash
    /// `tls.cert_subject` / `tls.cert_issuer` / `tls.cert_serial` /
    /// `tls.cert_fingerprint` — leaf-certificate facts (TLS ≤ 1.2).
    case certSubject, certIssuer, certSerial, certFingerprint
    /// `ssh.proto`, `ssh.software`, `ssh.hassh` and `ssh.hassh.server`.
    case sshProto, sshSoftware, sshHassh, sshHasshServer
    /// `smb.share`: the share that a client connects to.
    case smbShare
    case unknown(String)
}

/// A single `content` match and its position/case modifiers.
public struct ContentMatch: Equatable, Sendable {
    public var buffer: BufferKind
    public var pattern: [UInt8]
    public var negated: Bool
    public var nocase: Bool
    public var depth: Int?
    public var offset: Int?
    public var distance: Int?
    public var within: Int?
    public var fastPattern: Bool
    /// `startswith`: the content is at the start of the buffer.
    public var startsWith = false
    /// `endswith`: nothing follows the content in the buffer.
    public var endsWith = false

    /// Whether an option says where to look.
    var hasPosition: Bool { depth != nil || offset != nil || distance != nil || within != nil }

    public init(
        buffer: BufferKind,
        pattern: [UInt8],
        negated: Bool = false,
        nocase: Bool = false,
        depth: Int? = nil,
        offset: Int? = nil,
        distance: Int? = nil,
        within: Int? = nil,
        fastPattern: Bool = false
    ) {
        self.buffer = buffer
        self.pattern = pattern
        self.negated = negated
        self.nocase = nocase
        self.depth = depth
        self.offset = offset
        self.distance = distance
        self.within = within
        self.fastPattern = fastPattern
    }
}

/// Parsed `flow:` options.
public struct FlowSpec: Equatable, Sendable {
    public var toServer = false
    public var toClient = false
    public var established = false
    public var raw: [String]

    public init(raw: [String]) {
        self.raw = raw
        for token in raw {
            switch token.trimmingCharacters(in: .whitespaces) {
            case "to_server", "from_client": toServer = true
            case "to_client", "from_server": toClient = true
            case "established": established = true
            default: break
            }
        }
    }
}

/// Parsed `threshold:` / `detection_filter:` options. Controls how often
/// a matching rule is allowed to alert, not whether it matches.
public struct ThresholdSpec: Equatable, Sendable {
    public enum Kind: String, Sendable, Equatable {
        /// Alert at most `count` times per `seconds` window.
        case limit
        /// Alert once every `count` matches per window (then reset).
        case threshold
        /// Alert once per window after `count` matches.
        case both
        /// Alert on every match once `count` matches occur in the window.
        case detectionFilter
    }

    public enum Track: String, Sendable, Equatable {
        case bySrc, byDst, byRule, byFlow
    }

    public var kind: Kind
    public var track: Track
    public var count: Int
    public var seconds: Int

    public init(kind: Kind, track: Track = .byRule, count: Int = 1, seconds: Int = 0) {
        self.kind = kind
        self.track = track
        self.count = count
        self.seconds = seconds
    }
}

/// A numeric comparison in Suricata's keyword syntax: `8` (equal),
/// `<8`, `>8`, or `2<>8` (exclusive range) — the grammar shared by
/// `itype`, `icode`, and (later) `dsize`/`ttl`.
public struct NumericTest: Equatable, Sendable {
    public enum Comparison: Equatable, Sendable {
        case equal(Int)
        case notEqual(Int)
        case lessThan(Int)
        case lessThanOrEqual(Int)
        case greaterThan(Int)
        case greaterThanOrEqual(Int)
        /// Exclusive on both ends, matching Suricata: `min < x < max`.
        case between(Int, Int)
    }

    public let comparison: Comparison

    public init(comparison: Comparison) {
        self.comparison = comparison
    }

    /// Parses the keyword value; nil when it isn't valid numeric-test
    /// syntax (the rule is then deferred rather than half-enforced).
    public init?(_ text: String) {
        let t = text.trimmingCharacters(in: .whitespaces)
        if let range = t.range(of: "<>") {
            guard let lo = Int(t[..<range.lowerBound].trimmingCharacters(in: .whitespaces)),
                  let hi = Int(t[range.upperBound...].trimmingCharacters(in: .whitespaces))
            else { return nil }
            comparison = .between(lo, hi)
        } else if t.hasPrefix("<=") {
            guard let n = Int(t.dropFirst(2).trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .lessThanOrEqual(n)
        } else if t.hasPrefix(">=") {
            guard let n = Int(t.dropFirst(2).trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .greaterThanOrEqual(n)
        } else if t.hasPrefix("!=") {
            guard let n = Int(t.dropFirst(2).trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .notEqual(n)
        } else if t.hasPrefix("!") {
            guard let n = Int(t.dropFirst().trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .notEqual(n)
        } else if t.hasPrefix("<") {
            guard let n = Int(t.dropFirst().trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .lessThan(n)
        } else if t.hasPrefix(">") {
            guard let n = Int(t.dropFirst().trimmingCharacters(in: .whitespaces)) else { return nil }
            comparison = .greaterThan(n)
        } else {
            guard let n = Int(t) else { return nil }
            comparison = .equal(n)
        }
    }

    public func matches(_ value: Int) -> Bool {
        switch comparison {
        case .equal(let n): value == n
        case .notEqual(let n): value != n
        case .lessThan(let n): value < n
        case .lessThanOrEqual(let n): value <= n
        case .greaterThan(let n): value > n
        case .greaterThanOrEqual(let n): value >= n
        case .between(let lo, let hi): value > lo && value < hi
        }
    }
}

/// A `flags:`/`tcp.flags:` test — a set of TCP control bits plus how to
/// compare them (Suricata's `+`/`*`/`!` modifiers), and a mask of bits
/// to ignore (the part after a comma, e.g. `flags:S,CE`).
public struct TCPFlagSpec: Equatable, Sendable {
    public enum Match: Equatable, Sendable {
        /// Exactly these flags (ignoring masked bits) — the default.
        case exact
        /// `+`: all these set, others allowed.
        case all
        /// `*`: any of these set.
        case any
        /// `!`: none of these set.
        case not
    }

    public var flags: TCPFlags
    public var match: Match
    public var ignore: TCPFlags

    public init(flags: TCPFlags, match: Match = .exact, ignore: TCPFlags = []) {
        self.flags = flags
        self.match = match
        self.ignore = ignore
    }

    public func matches(_ actual: TCPFlags) -> Bool {
        let considered = actual.subtracting(ignore)
        switch match {
        case .exact: return considered == flags
        case .all: return considered.isSuperset(of: flags)
        case .any: return flags.isEmpty ? true : !considered.isDisjoint(with: flags)
        case .not: return considered.isDisjoint(with: flags)
        }
    }

    /// Parses a `flags:` value like `S`, `SA`, `!R`, `+SA`, or `S,CE`.
    /// Returns nil for syntax we don't recognize (the rule then defers).
    public init?(_ text: String) {
        var body = text.trimmingCharacters(in: .whitespaces)
        var match: Match = .exact
        if let first = body.first, "+*!".contains(first) {
            match = first == "+" ? .all : (first == "*" ? .any : .not)
            body = String(body.dropFirst())
        }
        let halves = body.split(separator: ",", maxSplits: 1, omittingEmptySubsequences: false)
        guard let flags = Self.parseLetters(String(halves[0])) else { return nil }
        let ignore = halves.count > 1 ? Self.parseLetters(String(halves[1])) : []
        guard let ignore else { return nil }
        self.init(flags: flags, match: match, ignore: ignore)
    }

    private static func parseLetters(_ text: String) -> TCPFlags? {
        var flags: TCPFlags = []
        for ch in text where ch != " " {
            switch ch {
            case "F": flags.insert(.fin)
            case "S": flags.insert(.syn)
            case "R": flags.insert(.rst)
            case "P": flags.insert(.psh)
            case "A": flags.insert(.ack)
            case "U": flags.insert(.urg)
            case "C": flags.insert(.cwr)
            case "E": flags.insert(.ece)
            case "0": break  // no flags
            default: return nil
            }
        }
        return flags
    }
}

/// A `pcre:` regular-expression match against a buffer. The pattern
/// source and flags are kept pure (so `Rule` stays `Equatable`); the
/// engine compiles it once. Suricata's buffer-selecting and matching
/// modifier letters are parsed here; unrecognized ones make the whole
/// keyword unsupported so the rule defers rather than under-matching.
public struct PCREPattern: Equatable, Sendable {
    public let source: String
    public let buffer: BufferKind
    public let negated: Bool
    public let caseInsensitive: Bool
    public let multiline: Bool
    public let dotAll: Bool

    public init(
        source: String,
        buffer: BufferKind,
        negated: Bool,
        caseInsensitive: Bool,
        multiline: Bool,
        dotAll: Bool
    ) {
        self.source = source
        self.buffer = buffer
        self.negated = negated
        self.caseInsensitive = caseInsensitive
        self.multiline = multiline
        self.dotAll = dotAll
    }

    /// The regex source with inline flags prepended, ready for `Regex`.
    public var compilableSource: String {
        var inline = ""
        if caseInsensitive { inline += "i" }
        if multiline { inline += "m" }
        if dotAll { inline += "s" }
        return inline.isEmpty ? source : "(?\(inline))\(source)"
    }

    /// Parses `"/pattern/modifiers"` (optionally `!`-prefixed) against
    /// the sticky buffer in effect. Returns nil when the modifiers name
    /// a buffer or feature we can't honor, so the rule defers.
    public static func parse(_ value: String, currentBuffer: BufferKind) -> PCREPattern? {
        var text = value.trimmingCharacters(in: .whitespaces)
        var negated = false
        if text.hasPrefix("!") {
            negated = true
            text = String(text.dropFirst()).trimmingCharacters(in: .whitespaces)
        }
        // Strip surrounding quotes.
        if text.hasPrefix("\""), text.hasSuffix("\""), text.count >= 2 {
            text = String(text.dropFirst().dropLast())
        }
        guard text.hasPrefix("/"), let lastSlash = text.lastIndex(of: "/"), lastSlash != text.startIndex
        else { return nil }

        let source = String(text[text.index(after: text.startIndex)..<lastSlash])
        let modifiers = String(text[text.index(after: lastSlash)...])

        var buffer = currentBuffer
        var caseInsensitive = false, multiline = false, dotAll = false
        for m in modifiers {
            switch m {
            case "i": caseInsensitive = true
            case "m": multiline = true
            case "s": dotAll = true
            case "U": buffer = .httpUri
            case "H": buffer = .httpHeader
            case "P": buffer = .httpRequestBody
            case "Q": buffer = .httpResponseBody
            case "G": break  // 'G' (ungreedy) — accepted, not honored specially
            default: return nil  // 'R' (relative), byte anchors, etc. — defer
            }
        }
        return PCREPattern(
            source: source, buffer: buffer, negated: negated,
            caseInsensitive: caseInsensitive, multiline: multiline, dotAll: dotAll
        )
    }
}

/// A `flowbits:` operation. Set/unset/toggle mutate a named bit on the
/// flow when the rule matches; isset/isnotset gate whether it matches;
/// noalert manages bits without producing an alert.
public enum FlowbitCommand: Equatable, Sendable {
    case set(String)
    case unset(String)
    case toggle(String)
    case isset(String)
    case isnotset(String)
    case noalert

    /// Parses a `flowbits:` value like `set,logged_in` or `noalert`.
    public init?(_ value: String) {
        let parts = value.split(separator: ",", maxSplits: 1).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard let verb = parts.first else { return nil }
        let name = parts.count > 1 ? parts[1] : nil
        switch verb {
        case "noalert": self = .noalert
        case "set": guard let name else { return nil }; self = .set(name)
        case "unset": guard let name else { return nil }; self = .unset(name)
        case "toggle": guard let name else { return nil }; self = .toggle(name)
        case "isset": guard let name else { return nil }; self = .isset(name)
        case "isnotset": guard let name else { return nil }; self = .isnotset(name)
        default: return nil
        }
    }
}

/// A `flowint:` operation — a named integer counter on the flow. The
/// mutating forms (`=`, `+`, `-`) change it when the rule matches; the
/// comparison forms (`==`, `!=`, `<`, `<=`, `>`, `>=`) and existence
/// forms (`isset`/`notset`) gate whether it matches. An unset counter
/// reads as 0 for comparisons.
public struct FlowintCommand: Equatable, Sendable {
    public enum Op: Equatable, Sendable {
        case assign, add, subtract              // mutate on match
        case eq, ne, lt, le, gt, ge             // gate the match
        case isset, notset                      // existence gate
    }

    public let name: String
    public let op: Op
    public let value: Int

    public init(name: String, op: Op, value: Int) {
        self.name = name
        self.op = op
        self.value = value
    }

    /// Parses `name,op[,value]`, e.g. `counter,+,1` or `counter,>,10`.
    public init?(_ value: String) {
        let parts = value.split(separator: ",").map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count >= 2, !parts[0].isEmpty else { return nil }
        self.name = parts[0]
        let opToken = parts[1]
        let operand = parts.count > 2 ? Int(parts[2]) : nil

        switch opToken {
        case "isset": op = .isset; self.value = 0
        case "notset": op = .notset; self.value = 0
        case "=", "+", "-", "==", "!=", "<", "<=", ">", ">=":
            guard let operand else { return nil }
            self.value = operand
            switch opToken {
            case "=": op = .assign
            case "+": op = .add
            case "-": op = .subtract
            case "==": op = .eq
            case "!=": op = .ne
            case "<": op = .lt
            case "<=": op = .le
            case ">": op = .gt
            case ">=": op = .ge
            default: return nil
            }
        default:
            return nil
        }
    }

    /// True for the forms that gate a match (rather than mutate on it).
    public var isGate: Bool {
        switch op {
        case .assign, .add, .subtract: false
        default: true
        }
    }
}

/// One detection element, in source order. Content modifiers and sticky
/// buffers are folded into `content`; options not yet interpreted are
/// preserved as `unsupported` so a rule still round-trips.
public enum Matcher: Equatable, Sendable {
    case content(ContentMatch)
    case flow(FlowSpec)
    case threshold(ThresholdSpec)
    /// `flowbits:` — cross-rule state on the flow.
    case flowbit(FlowbitCommand)
    /// `flowint:` — a named integer counter on the flow.
    case flowint(FlowintCommand)
    /// `itype:` — the ICMP message type.
    case icmpType(NumericTest)
    /// `icode:` — the ICMP message code.
    case icmpCode(NumericTest)
    /// `dsize:` — the payload byte length.
    case dsize(NumericTest)
    /// `ttl:` — the IPv4 TTL / IPv6 hop limit.
    case ipTTL(NumericTest)
    /// `flags:` / `tcp.flags:` — TCP control bits.
    case tcpFlags(TCPFlagSpec)
    /// `urilen:` and friends — the length of a named buffer.
    case bufferLength(BufferKind, NumericTest)
    /// `pcre:` — a regex against a buffer.
    case pcre(PCREPattern)
    /// `dataset:` — membership of a buffer in a loaded set.
    case dataset(DatasetCommand)
    /// `datarep:` — reputation of a buffer's value in a loaded set.
    case datarep(DatarepCommand)
    case unsupported(keyword: String, value: String?)
}

/// Rule metadata. `sid` is required by Suricata and by this parser.
public struct RuleMeta: Equatable, Sendable {
    public var sid: Int
    public var rev: Int
    public var message: String?
    public var classtype: String?
    public var priority: Int?
    public var references: [String]
    /// Free-form `metadata:` entries (comma-separated key/value pairs);
    /// informational, not used for matching.
    public var metadata: [String]

    public init(
        sid: Int,
        rev: Int = 1,
        message: String? = nil,
        classtype: String? = nil,
        priority: Int? = nil,
        references: [String] = [],
        metadata: [String] = []
    ) {
        self.sid = sid
        self.rev = rev
        self.message = message
        self.classtype = classtype
        self.priority = priority
        self.references = references
        self.metadata = metadata
    }
}

/// A fully parsed detection rule.
public struct Rule: Equatable, Sendable {
    public let header: RuleHeader
    public let meta: RuleMeta
    public let matchers: [Matcher]
    /// Every option keyword in source order, for stats and coverage
    /// reporting (including ones kept as `unsupported`).
    public let optionKeywords: [String]
    public let raw: String
    public let line: Int

    /// Convenience: the content matches among the matchers.
    public var contentMatches: [ContentMatch] {
        matchers.compactMap { if case let .content(c) = $0 { c } else { nil } }
    }

    /// The rule's `flow` constraint, if it has one.
    public var flowSpec: FlowSpec? {
        for matcher in matchers {
            if case let .flow(spec) = matcher { return spec }
        }
        return nil
    }

    /// The rule's `threshold` / `detection_filter` constraint, if any.
    public var thresholdSpec: ThresholdSpec? {
        for matcher in matchers {
            if case let .threshold(spec) = matcher { return spec }
        }
        return nil
    }

    /// The rule's `itype` constraint, if any.
    public var icmpTypeTest: NumericTest? {
        for matcher in matchers {
            if case let .icmpType(test) = matcher { return test }
        }
        return nil
    }

    /// The rule's `icode` constraint, if any.
    public var icmpCodeTest: NumericTest? {
        for matcher in matchers {
            if case let .icmpCode(test) = matcher { return test }
        }
        return nil
    }

    /// The `pcre` matchers on this rule (there can be several).
    public var pcrePatterns: [PCREPattern] {
        matchers.compactMap { if case let .pcre(p) = $0 { p } else { nil } }
    }

    /// The `flowbits` commands on this rule, in source order.
    public var flowbitCommands: [FlowbitCommand] {
        matchers.compactMap { if case let .flowbit(c) = $0 { c } else { nil } }
    }

    /// The `flowint` commands on this rule, in source order.
    public var flowintCommands: [FlowintCommand] {
        matchers.compactMap { if case let .flowint(c) = $0 { c } else { nil } }
    }

    /// The `dataset` commands on this rule.
    public var datasetCommands: [DatasetCommand] {
        matchers.compactMap { if case let .dataset(c) = $0 { c } else { nil } }
    }

    /// The `datarep` commands on this rule.
    public var datarepCommands: [DatarepCommand] {
        matchers.compactMap { if case let .datarep(c) = $0 { c } else { nil } }
    }

    /// True when a `flowbits:noalert` asks the rule to manage bits
    /// silently (match and set, but emit no alert).
    public var flowbitNoAlert: Bool {
        flowbitCommands.contains(.noalert)
    }

    /// True when the rule carries a matcher that can only be evaluated
    /// on a raw packet (`dsize`, `ttl`, `flags`, `itype`, `icode`) —
    /// used to keep such rules off the transaction path, where there is
    /// no packet to test.
    public var hasPacketOnlyMatchers: Bool {
        matchers.contains { matcher in
            switch matcher {
            case .dsize, .ipTTL, .tcpFlags, .icmpType, .icmpCode: true
            default: false
            }
        }
    }

    /// True when the rule can match TCP content that spans segments: it
    /// requires some payload content, and nothing that belongs to one packet.
    var appliesToStream: Bool {
        guard header.proto == .tcp || header.proto == .ip || header.proto.isApplicationLayer,
            !referencesAppLayerBuffer, !hasPacketOnlyMatchers,
            contentMatches.contains(where: { !$0.negated && !$0.pattern.isEmpty })
        else { return false }
        return !matchers.contains { matcher in
            switch matcher {
            // These describe the whole payload of a packet.
            case .bufferLength, .dataset, .datarep: true
            case .content(let content): content.endsWith
            default: false
            }
        }
    }

    /// True when the rule looks at the bytes of packets as they are.
    var inspectsPayload: Bool {
        matchers.contains { matcher in
            switch matcher {
            case .content(let c): c.buffer == .payload
            case .pcre(let p): p.buffer == .payload
            case .bufferLength(let b, _): b == .payload
            case .dataset(let c): c.buffer == .payload
            case .datarep(let c): c.buffer == .payload
            default: false
            }
        }
    }

    /// True when the header alone decides, apart from the direction and state
    /// of the flow.
    var hasOnlyHeader: Bool {
        matchers.allSatisfy { matcher in
            switch matcher {
            case .flow, .threshold, .flowbit(.noalert): true
            default: false
            }
        }
    }

    /// Whether a match of this `pass` rule lets the rest of the connection
    /// pass, as in Suricata: rules about addresses alone, an application
    /// protocol or the content of a TCP stream do, and others only let the
    /// packet pass.
    func passesWholeFlow(transport: PacketInspection.Transport) -> Bool {
        if header.proto.isApplicationLayer || referencesAppLayerBuffer { return true }
        if appliesToStream { return transport == .tcp }
        return hasOnlyHeader && flowSpec == nil && header.sourcePort == .any && header.destinationPort == .any
    }

    /// True when a position counts from the start of the payload.
    var isAnchoredToStart: Bool {
        if let first = contentMatches.first, first.distance != nil || first.within != nil { return true }
        return contentMatches.contains { $0.offset != nil || $0.depth != nil || $0.startsWith }
            || pcrePatterns.contains { $0.source.contains("^") || $0.source.contains("\\A") }
    }

    /// True when any matcher targets an unrecognized sticky buffer (such
    /// as `file_data` or an unsupported dotted buffer), so the engine
    /// defers the rule rather than silently failing or false-positiving
    /// on negated content.
    public var hasUnknownBuffer: Bool {
        func isUnknown(_ kind: BufferKind) -> Bool {
            if case .unknown = kind { return true }
            return false
        }
        return matchers.contains { matcher in
            switch matcher {
            case .content(let c): isUnknown(c.buffer)
            case .pcre(let p): isUnknown(p.buffer)
            case .bufferLength(let b, _): isUnknown(b)
            case .dataset(let c): isUnknown(c.buffer)
            case .datarep(let c): isUnknown(c.buffer)
            default: false
            }
        }
    }

    /// True when the rule inspects any app-layer buffer (`http.uri`,
    /// `tls.sni`, …) via content, `pcre`, or a length test — so it must
    /// be evaluated on completed transactions, not raw packets.
    public var referencesAppLayerBuffer: Bool {
        if contentMatches.contains(where: { $0.buffer != .payload }) { return true }
        return matchers.contains { matcher in
            switch matcher {
            case .pcre(let p): p.buffer != .payload
            case .bufferLength(let b, _): b != .payload
            case .dataset(let c): c.buffer != .payload
            case .datarep(let c): c.buffer != .payload
            default: false
            }
        }
    }
}
