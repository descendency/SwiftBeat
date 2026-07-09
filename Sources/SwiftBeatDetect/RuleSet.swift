import Foundation

/// A parsed collection of rules plus the errors from lines that failed,
/// so a whole ruleset can be loaded without one bad rule aborting it.
public struct RuleSet: Sendable {
    public let rules: [Rule]
    public let errors: [RuleParseError]
    /// Non-blank, non-comment logical lines seen (parsed + failed).
    public let ruleLines: Int

    public init(rules: [Rule], errors: [RuleParseError], ruleLines: Int) {
        self.rules = rules
        self.errors = errors
        self.ruleLines = ruleLines
    }

    public static func load(path: String) throws -> RuleSet {
        let text = try String(contentsOfFile: path, encoding: .utf8)
        return parse(text: text)
    }

    /// Loads and merges several rule files into one set — Suricata's
    /// multiple `-S` / rule-files behavior. Errors and counts accumulate.
    public static func load(paths: [String]) throws -> RuleSet {
        var rules: [Rule] = []
        var errors: [RuleParseError] = []
        var ruleLines = 0
        for path in paths {
            let set = try load(path: path)
            rules += set.rules
            errors += set.errors
            ruleLines += set.ruleLines
        }
        return RuleSet(rules: rules, errors: errors, ruleLines: ruleLines)
    }

    /// Parses rule text: joins `\`-continued lines, skips blanks and
    /// `#` comments, and collects a `RuleParseError` per failed rule.
    public static func parse(text: String) -> RuleSet {
        var rules: [Rule] = []
        var errors: [RuleParseError] = []
        var ruleLines = 0

        var buffer = ""
        var startLine = 0
        var lineNumber = 0

        func flush(_ logical: String, at line: Int) {
            let trimmed = logical.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { return }
            ruleLines += 1
            do {
                rules.append(try RuleParser.parse(trimmed, lineNumber: line))
            } catch let failure as RuleParseFailure {
                errors.append(RuleParseError(
                    line: line,
                    reason: failure.reason,
                    snippet: String(trimmed.prefix(80))
                ))
            } catch {
                errors.append(RuleParseError(
                    line: line,
                    reason: "\(error)",
                    snippet: String(trimmed.prefix(80))
                ))
            }
        }

        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            lineNumber += 1
            var line = String(rawLine)
            if line.hasSuffix("\r") { line.removeLast() }

            // Skip blanks and comments only when not mid-continuation.
            if buffer.isEmpty {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
                startLine = lineNumber
            }

            if line.hasSuffix("\\") {
                buffer += line.dropLast()
            } else {
                buffer += line
                flush(buffer, at: startLine)
                buffer = ""
            }
        }
        if !buffer.isEmpty { flush(buffer, at: startLine) }

        return RuleSet(rules: rules, errors: errors, ruleLines: ruleLines)
    }

    // MARK: Coverage stats

    /// How often each option keyword appears across parsed rules.
    public var keywordFrequency: [String: Int] {
        tally(rules.flatMap { $0.optionKeywords })
    }

    /// Keywords appearing in parsed rules that the parser preserved as
    /// `unsupported` rather than interpreting — the to-do list for
    /// later phases.
    public var unsupportedKeywordFrequency: [String: Int] {
        let unsupported = rules.flatMap { rule in
            rule.optionKeywords.filter { !RuleParser.interpretedKeywords.contains($0) }
        }
        return tally(unsupported)
    }

    public var actionFrequency: [String: Int] {
        tally(rules.map { $0.header.action.rawValue })
    }

    public var protocolFrequency: [String: Int] {
        tally(rules.map { $0.header.proto.name })
    }

    private func tally(_ values: [String]) -> [String: Int] {
        var counts: [String: Int] = [:]
        for value in values { counts[value, default: 0] += 1 }
        return counts
    }
}
