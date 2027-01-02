import Foundation

/// A value in a log with Zeek's layout. Zeek leaves out what is not known
/// rather than writing zero, so columns without a value have none of these.
public enum ZeekValue: Sendable, Hashable {
    case text(String)
    case count(Int)
    /// A time or an interval, in seconds.
    case seconds(Double)
    case bool(Bool)
    /// A set or a vector of texts.
    case list([String])
    /// A vector of intervals.
    case intervals([Double])
    /// A vector of counts.
    case counts([Int])
    /// A text that is not UTF-8. Its other bytes are escaped.
    case bytes([UInt8])

    var text: String? { if case .text(let text) = self { text } else { nil } }
    var seconds: Double? { if case .seconds(let seconds) = self { seconds } else { nil } }

    private static func escaped(_ bytes: [UInt8]) -> String {
        bytes.map { 0x20..<0x7F ~= $0 && $0 != 0x5C ? String(UnicodeScalar($0)) : String(format: "\\x%02x", $0) }.joined()
    }

    fileprivate func append(to line: inout TSVLine) {
        switch self {
        case .text(let text): line.add(text)
        case .count(let count): line.add(count)
        case .seconds(let seconds): line.add(seconds: seconds)
        case .bool(let value): line.add(verbatim: value ? "T" : "F")
        case .list(let list): list.isEmpty ? line.add("") : line.add(list)
        case .intervals(let list): list.isEmpty ? line.add("") : line.add(seconds: list)
        case .counts(let list): list.isEmpty ? line.add("") : line.add(list.map(String.init))
        case .bytes(let bytes): line.add(verbatim: Self.escaped(bytes))
        }
    }
}

extension ZeekValue: Encodable {
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .text(let text): try container.encode(text)
        case .count(let count): try container.encode(count)
        case .seconds(let seconds): try container.encode(seconds)
        case .bool(let value): try container.encode(value)
        case .list(let list): try container.encode(list)
        case .intervals(let list): try container.encode(list)
        case .counts(let list): try container.encode(list)
        case .bytes(let bytes): try container.encode(String(decoding: bytes, as: UTF8.self))
        }
    }
}

/// The columns of a log of Zeek, with Zeek's types.
public struct ZeekSchema: Sendable {
    public let log: String
    public let columns: [(name: String, type: String)]

    /// `columns` has `name:type` for each, separated by spaces.
    init(_ log: String, _ columns: String) {
        self.log = log
        self.columns = columns.split(whereSeparator: \.isWhitespace).map { column in
            let colon = column.firstIndex(of: ":")!
            return (String(column[..<colon]), String(column[column.index(after: colon)...]))
        }
    }

    init(_ log: String, columns: [(name: String, type: String)]) { (self.log, self.columns) = (log, columns) }

    /// The lines before the first record, which tools such as `zeek-cut` read.
    public func header(openedAt date: Date) -> String {
        [
            "#separator \\x09", "#set_separator\t,", "#empty_field\t(empty)", "#unset_field\t-", "#path\t\(log)",
            "#open\t\(Self.stamp(date))", "#fields\t" + columns.map(\.name).joined(separator: "\t"),
            "#types\t" + columns.map(\.type).joined(separator: "\t"),
        ].joined(separator: "\n")
    }

    /// The line after the last record.
    public static func footer(closedAt date: Date) -> String { "#close\t\(stamp(date))" }

    private static func stamp(_ date: Date) -> String {
        let calendar = Calendar(identifier: .gregorian)
        let parts = calendar.dateComponents([.year, .month, .day, .hour, .minute, .second], from: date)
        return String(
            format: "%04d-%02d-%02d-%02d-%02d-%02d", parts.year!, parts.month!, parts.day!, parts.hour!,
            parts.minute!, parts.second!)
    }
}

/// One record of a log with Zeek's layout.
public struct ZeekRow: Sendable, Hashable, Encodable {
    public let log: String
    public private(set) var values: [String: ZeekValue] = [:]

    public init(log: String) { self.log = log }

    public subscript(name: String) -> ZeekValue? {
        get { values[name] }
        set { values[name] = newValue }
    }
    mutating func set(_ name: String, _ text: String?) { values[name] = text.map(ZeekValue.text) }
    mutating func set(_ name: String, _ count: Int?) { values[name] = count.map(ZeekValue.count) }
    mutating func set(_ name: String, _ value: Bool?) { values[name] = value.map(ZeekValue.bool) }
    mutating func set(_ name: String, seconds: Double?) { values[name] = seconds.map(ZeekValue.seconds) }
    /// Leaves the column unset if the list is empty.
    mutating func set(_ name: String, list: [String]) { values[name] = list.isEmpty ? nil : .list(list) }

    mutating func set(_ name: String, bytes: [UInt8]) {
        let text = String(decoding: bytes, as: UTF8.self)
        values[name] = text.utf8.elementsEqual(bytes) ? .text(text) : .bytes(bytes)
    }

    /// The record as a line with the columns of `schema`.
    public func line(_ schema: ZeekSchema) -> String {
        var line = TSVLine()
        for column in schema.columns {
            if let value = values[column.name] { value.append(to: &line) } else { line.add(verbatim: "-") }
        }
        return line.text
    }

    private struct Key: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(_ name: String) { stringValue = name }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: Key.self)
        for (name, value) in values { try container.encode(value, forKey: Key(name)) }
    }
}
