import Foundation

/// The dynamic value type of the policy layer — and, by design, of the
/// embedded language we intend to build on top of it later. Handlers
/// read event fields and state as `PolicyValue`s; an interpreter would
/// evaluate expressions to the same type. `unset` is the explicit
/// "no value" (Zeek's unset), deliberately *not* named `none` so it
/// never collides with `Optional.none`.
public enum PolicyValue: Sendable, Equatable {
    case string(String)
    case count(Int)
    case double(Double)
    case bool(Bool)
    case address(String)
    case port(UInt16)
    case interval(Double)
    case unset

    public var isUnset: Bool { self == .unset }

    /// Truthiness for `if @state` conditions: unset is false, numbers are
    /// nonzero, strings are non-empty, bools are themselves.
    public var isTruthy: Bool {
        switch self {
        case .unset: false
        case .bool(let value): value
        case .count(let value): value != 0
        case .port(let value): value != 0
        case .double(let value), .interval(let value): value != 0
        case .string(let value), .address(let value): !value.isEmpty
        }
    }

    public var stringValue: String? {
        switch self {
        case .string(let value), .address(let value): value
        default: nil
        }
    }

    public var intValue: Int? {
        switch self {
        case .count(let value): value
        case .port(let value): Int(value)
        default: nil
        }
    }

    public var doubleValue: Double? {
        switch self {
        case .double(let value), .interval(let value): value
        case .count(let value): Double(value)
        case .port(let value): Double(value)
        default: nil
        }
    }

    public var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    /// True when the value is a string/address containing `needle`.
    public func contains(_ needle: String) -> Bool {
        stringValue?.contains(needle) ?? false
    }

    /// A stable rendering for logs and (later) string interpolation.
    public var description: String {
        switch self {
        case .string(let value), .address(let value): value
        case .count(let value): String(value)
        case .port(let value): String(value)
        case .double(let value): String(format: "%g", value)
        case .interval(let value): String(format: "%.6f", value)
        case .bool(let value): value ? "T" : "F"
        case .unset: "-"
        }
    }
}
