import Foundation

enum PolicyToken: Equatable, Sendable {
    case event, ifKeyword, elseKeyword, notice, contains, setKeyword, countKeyword
    case identifier(String), string(String), number(Int)
    case lbrace, rbrace, lparen, rparen, lbracket, rbracket, semicolon
    case at, assign, comma
    case eq, neq, lt, gt, le, ge, and, or, not
    case eof
}

struct PolicyTokenInfo: Equatable, Sendable {
    let token: PolicyToken
    let line: Int
}

/// Turns policy source into a flat token stream. Supports `#` line
/// comments and `"..."` strings with `\n \t \" \\` escapes. Field names
/// may contain dots (`id.resp_h`) so they lex as a single identifier.
enum PolicyLexer {
    static func tokenize(_ source: String) throws -> [PolicyTokenInfo] {
        var tokens: [PolicyTokenInfo] = []
        let chars = Array(source)
        var i = 0
        var line = 1

        func identStart(_ c: Character) -> Bool { c.isLetter || c == "_" }
        func identBody(_ c: Character) -> Bool { c.isLetter || c.isNumber || c == "_" || c == "." }
        func twoChar(_ a: Character, _ b: Character) -> Bool {
            i + 1 < chars.count && chars[i] == a && chars[i + 1] == b
        }

        while i < chars.count {
            let c = chars[i]
            if c == "\n" { line += 1; i += 1; continue }
            if c == " " || c == "\t" || c == "\r" { i += 1; continue }
            if c == "#" {
                while i < chars.count && chars[i] != "\n" { i += 1 }
                continue
            }

            if c == "\"" {
                i += 1
                var value = ""
                while i < chars.count && chars[i] != "\"" {
                    if chars[i] == "\\" && i + 1 < chars.count {
                        i += 1
                        switch chars[i] {
                        case "n": value.append("\n")
                        case "t": value.append("\t")
                        case "\"": value.append("\"")
                        case "\\": value.append("\\")
                        default: value.append(chars[i])
                        }
                    } else {
                        value.append(chars[i])
                    }
                    i += 1
                }
                if i >= chars.count {
                    throw PolicyParseError(message: "unterminated string", line: line)
                }
                i += 1  // closing quote
                tokens.append(PolicyTokenInfo(token: .string(value), line: line))
                continue
            }

            if c.isNumber {
                var digits = ""
                while i < chars.count && chars[i].isNumber { digits.append(chars[i]); i += 1 }
                guard let number = Int(digits) else {
                    throw PolicyParseError(message: "invalid number '\(digits)'", line: line)
                }
                tokens.append(PolicyTokenInfo(token: .number(number), line: line))
                continue
            }

            if identStart(c) {
                var name = ""
                while i < chars.count && identBody(chars[i]) { name.append(chars[i]); i += 1 }
                let token: PolicyToken
                switch name {
                case "event": token = .event
                case "if": token = .ifKeyword
                case "else": token = .elseKeyword
                case "notice": token = .notice
                case "contains": token = .contains
                case "set": token = .setKeyword
                case "count": token = .countKeyword
                default: token = .identifier(name)
                }
                tokens.append(PolicyTokenInfo(token: token, line: line))
                continue
            }

            if twoChar("=", "=") { tokens.append(PolicyTokenInfo(token: .eq, line: line)); i += 2; continue }
            if twoChar("!", "=") { tokens.append(PolicyTokenInfo(token: .neq, line: line)); i += 2; continue }
            if twoChar("<", "=") { tokens.append(PolicyTokenInfo(token: .le, line: line)); i += 2; continue }
            if twoChar(">", "=") { tokens.append(PolicyTokenInfo(token: .ge, line: line)); i += 2; continue }
            if twoChar("&", "&") { tokens.append(PolicyTokenInfo(token: .and, line: line)); i += 2; continue }
            if twoChar("|", "|") { tokens.append(PolicyTokenInfo(token: .or, line: line)); i += 2; continue }

            switch c {
            case "{": tokens.append(PolicyTokenInfo(token: .lbrace, line: line))
            case "}": tokens.append(PolicyTokenInfo(token: .rbrace, line: line))
            case "(": tokens.append(PolicyTokenInfo(token: .lparen, line: line))
            case ")": tokens.append(PolicyTokenInfo(token: .rparen, line: line))
            case "[": tokens.append(PolicyTokenInfo(token: .lbracket, line: line))
            case "]": tokens.append(PolicyTokenInfo(token: .rbracket, line: line))
            case ",": tokens.append(PolicyTokenInfo(token: .comma, line: line))
            case ";": tokens.append(PolicyTokenInfo(token: .semicolon, line: line))
            case "@": tokens.append(PolicyTokenInfo(token: .at, line: line))
            case "=": tokens.append(PolicyTokenInfo(token: .assign, line: line))
            case "<": tokens.append(PolicyTokenInfo(token: .lt, line: line))
            case ">": tokens.append(PolicyTokenInfo(token: .gt, line: line))
            case "!": tokens.append(PolicyTokenInfo(token: .not, line: line))
            default:
                throw PolicyParseError(message: "unexpected character '\(c)'", line: line)
            }
            i += 1
        }

        tokens.append(PolicyTokenInfo(token: .eof, line: line))
        return tokens
    }
}
