import Foundation

/// Suricata's `classification.config` — a map from a rule's `classtype`
/// short name to a human-readable category and a default priority
/// (1 = most severe). Used to enrich `fast.log` and EVE alerts.
public struct ClassificationConfig: Sendable {
    public struct Entry: Sendable, Equatable {
        public let description: String
        public let priority: Int

        public init(description: String, priority: Int) {
            self.description = description
            self.priority = priority
        }
    }

    private let entries: [String: Entry]

    public init(entries: [String: Entry] = [:]) {
        self.entries = entries
    }

    public subscript(_ classtype: String) -> Entry? { entries[classtype] }

    public var count: Int { entries.count }

    /// Parses `config classification: shortname,Description,priority`
    /// lines, ignoring comments and anything else.
    public static func parse(text: String) -> ClassificationConfig {
        let prefix = "config classification:"
        var map: [String: Entry] = [:]
        for rawLine in text.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix(prefix) else { continue }
            let body = line.dropFirst(prefix.count)
            // shortname,description,priority — the description may itself
            // contain no comma (Suricata's format), so split into 3.
            let parts = body.split(separator: ",", maxSplits: 2).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            guard parts.count == 3, !parts[0].isEmpty, let priority = Int(parts[2]) else { continue }
            map[parts[0]] = Entry(description: parts[1], priority: priority)
        }
        return ClassificationConfig(entries: map)
    }

    public static func load(path: String) throws -> ClassificationConfig {
        parse(text: try String(contentsOfFile: path, encoding: .utf8))
    }
}
