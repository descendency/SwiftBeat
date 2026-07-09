import Foundation

/// One DNS answer record, as a plain value (no SwiftPacket types):
/// the owner name, the type mnemonic ("A", "CNAME", `TYPEn`), the
/// rendered rdata ("93.184.216.34", "10 mail.example.com", …), and the
/// TTL. Rendering comes from SwiftPacket's typed rdata decoding.
public struct DNSAnswerInfo: Codable, Sendable, Equatable {
    public let name: String
    public let typeName: String
    public let rdata: String
    public let ttl: UInt32

    public init(name: String, typeName: String, rdata: String, ttl: UInt32) {
        self.name = name
        self.typeName = typeName
        self.rdata = rdata
        self.ttl = ttl
    }
}

/// Extracts structured fields from the DNS analyzer's summary strings.
/// The producer (`dnsMessageView`) formats them as `"<QTYPE> <name>"`
/// and `"<RCODE>, <n> answer(s)"`, so parsing here is reliable — both
/// ends are ours.
enum DNSFields {
    /// "A example.com" → "A".
    static func queryType(fromQuerySummary summary: String?) -> String? {
        guard let summary, let space = summary.firstIndex(of: " ") else { return nil }
        return String(summary[..<space])
    }

    /// "NOERROR, 1 answer(s)" → "NOERROR".
    static func responseCode(fromResponseSummary summary: String?) -> String? {
        summary?.components(separatedBy: ", ").first
    }

    /// "NOERROR, 1 answer(s)" → 1.
    static func answerCount(fromResponseSummary summary: String?) -> Int? {
        guard let summary else { return nil }
        let parts = summary.components(separatedBy: ", ")
        guard parts.count > 1 else { return nil }
        let digits = parts[1].prefix { $0.isNumber }
        return Int(digits)
    }
}
