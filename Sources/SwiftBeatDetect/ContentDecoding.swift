import Foundation

/// Decodes a Suricata `content` value into raw bytes.
///
/// The value (already stripped of its surrounding quotes) mixes literal
/// characters with `|hex hex|` byte sections and backslash escapes:
///
///     "GET"            → [0x47, 0x45, 0x54]
///     "|00 01|A"       → [0x00, 0x01, 0x41]
///     "a\;b"           → [0x61, 0x3B, 0x62]
///
/// Recognized escapes are `\;`, `\"`, and `\\`. A backslash before any
/// other character — or at the very end — is kept as a literal
/// backslash, matching Suricata's leniency. Throws only on malformed
/// hex (odd digit count or non-hex).
enum ContentDecoder {
    static func decode(_ inner: String) throws -> [UInt8] {
        var bytes: [UInt8] = []
        let chars = Array(inner)
        var i = 0

        while i < chars.count {
            let c = chars[i]
            if c == "|" {
                // Hex section runs to the next '|'.
                var j = i + 1
                var hex = ""
                while j < chars.count, chars[j] != "|" {
                    if chars[j] != " " { hex.append(chars[j]) }
                    j += 1
                }
                guard j < chars.count else {
                    throw RuleParseFailure.badContent("unterminated hex section")
                }
                guard hex.count.isMultiple(of: 2) else {
                    throw RuleParseFailure.badContent("odd hex digit count in |\(hex)|")
                }
                var k = hex.startIndex
                while k < hex.endIndex {
                    let next = hex.index(k, offsetBy: 2)
                    guard let byte = UInt8(hex[k..<next], radix: 16) else {
                        throw RuleParseFailure.badContent("invalid hex byte in |\(hex)|")
                    }
                    bytes.append(byte)
                    k = next
                }
                i = j + 1
            } else if c == "\\" {
                if i + 1 < chars.count {
                    let next = chars[i + 1]
                    switch next {
                    case ";", "\"", "\\":
                        bytes.append(contentsOf: Array(String(next).utf8))
                        i += 2
                    default:
                        // Not a recognized escape: the backslash is
                        // literal; process the next char normally.
                        bytes.append(0x5C)
                        i += 1
                    }
                } else {
                    // Trailing backslash: literal.
                    bytes.append(0x5C)
                    i += 1
                }
            } else {
                bytes.append(contentsOf: Array(String(c).utf8))
                i += 1
            }
        }
        return bytes
    }
}
