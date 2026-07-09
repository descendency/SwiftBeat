import Foundation

/// A `dataset:` command — membership of the current sticky buffer in a
/// named set loaded from a file (Suricata's blocklist matching).
///
/// Scope: read-only `isset`/`isnotset` against `type string` sets, whose
/// files hold one base64-encoded entry per line (the Suricata format).
/// Stateful `set`/`save` and the hash/IP key types are future work.
public struct DatasetCommand: Equatable, Sendable {
    public enum Command: Equatable, Sendable {
        case isset, isnotset
    }

    public let command: Command
    public let name: String
    public let loadPath: String
    public let buffer: BufferKind

    public init(command: Command, name: String, loadPath: String, buffer: BufferKind) {
        self.command = command
        self.name = name
        self.loadPath = loadPath
        self.buffer = buffer
    }

    /// Parses `isset,<name>,type string,load <file>` (and `isnotset`)
    /// against the sticky buffer in effect. Returns nil for anything we
    /// don't support, so the rule defers.
    public static func parse(_ value: String, currentBuffer: BufferKind) -> DatasetCommand? {
        let parts = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return nil }
        let command: Command
        switch parts[0] {
        case "isset": command = .isset
        case "isnotset": command = .isnotset
        default: return nil  // 'set' (stateful) not supported yet → defer
        }
        let name = parts[1]
        guard !name.isEmpty else { return nil }

        var loadPath: String?
        var kind = "string"
        for part in parts.dropFirst(2) {
            if part.hasPrefix("load ") { loadPath = String(part.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
            else if part.hasPrefix("type ") { kind = String(part.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
        }
        guard kind == "string", let loadPath, !loadPath.isEmpty else { return nil }
        return DatasetCommand(command: command, name: name, loadPath: loadPath, buffer: currentBuffer)
    }
}

/// A `datarep:` command — like `dataset`, but each entry carries a
/// reputation value the rule compares against (`datarep:<name>,<op>,
/// <value>,type string,load <file>`). The file holds `base64value,rep`
/// lines.
public struct DatarepCommand: Equatable, Sendable {
    public enum Op: Equatable, Sendable {
        case lt, le, gt, ge, eq, ne
    }

    public let name: String
    public let op: Op
    public let value: Int
    public let loadPath: String
    public let buffer: BufferKind

    public init(name: String, op: Op, value: Int, loadPath: String, buffer: BufferKind) {
        self.name = name
        self.op = op
        self.value = value
        self.loadPath = loadPath
        self.buffer = buffer
    }

    public func compare(_ reputation: Int) -> Bool {
        switch op {
        case .lt: reputation < value
        case .le: reputation <= value
        case .gt: reputation > value
        case .ge: reputation >= value
        case .eq: reputation == value
        case .ne: reputation != value
        }
    }

    public static func parse(_ value: String, currentBuffer: BufferKind) -> DatarepCommand? {
        let parts = value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 3 else { return nil }
        let name = parts[0]
        let op: Op
        switch parts[1] {
        case "<": op = .lt
        case "<=": op = .le
        case ">": op = .gt
        case ">=": op = .ge
        case "==": op = .eq
        case "!=": op = .ne
        default: return nil
        }
        guard !name.isEmpty, let threshold = Int(parts[2]) else { return nil }

        var loadPath: String?
        var kind = "string"
        for part in parts.dropFirst(3) {
            if part.hasPrefix("load ") { loadPath = String(part.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
            else if part.hasPrefix("type ") { kind = String(part.dropFirst(5)).trimmingCharacters(in: .whitespaces) }
        }
        guard kind == "string", let loadPath, !loadPath.isEmpty else { return nil }
        return DatarepCommand(name: name, op: op, value: threshold, loadPath: loadPath, buffer: currentBuffer)
    }
}

/// The loaded contents of the `dataset`/`datarep` files a rule set
/// references — immutable after construction, so it lives on the
/// (Sendable) engine and is shared across the capture tasks.
public struct DatasetStore: Sendable {
    private var sets: [String: Set<Data>] = [:]
    private var reps: [String: [Data: Int]] = [:]

    public init() {}

    /// Whether `value` is a member of the named set.
    public func contains(_ name: String, _ value: [UInt8]) -> Bool {
        sets[name]?.contains(Data(value)) ?? false
    }

    /// The reputation of `value` in the named datarep, if present.
    public func reputation(_ name: String, _ value: [UInt8]) -> Int? {
        reps[name]?[Data(value)]
    }

    /// Loads a `type string` set file (base64 entries, one per line).
    /// A missing/unreadable file yields an empty set (so `isset` never
    /// matches) rather than throwing — a malformed feed shouldn't crash
    /// the engine. Returns whether the file loaded.
    @discardableResult
    public mutating func loadSet(name: String, path: String) -> Bool {
        guard sets[name] == nil else { return true }  // already loaded
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
            sets[name] = []
            return false
        }
        var members: Set<Data> = []
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, !trimmed.hasPrefix("#") else { continue }
            if let data = Data(base64Encoded: trimmed) { members.insert(data) }
        }
        sets[name] = members
        return true
    }

    /// Loads a `type string` datarep file (`base64value,reputation`).
    @discardableResult
    public mutating func loadRep(name: String, path: String) -> Bool {
        guard reps[name] == nil else { return true }
        guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
            reps[name] = [:]
            return false
        }
        var map: [Data: Int] = [:]
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            guard fields.count >= 2, let data = Data(base64Encoded: fields[0]),
                  let rep = Int(fields[1]) else { continue }
            map[data] = rep
        }
        reps[name] = map
        return true
    }
}
