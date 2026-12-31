import Foundation

/// A parse/compile failure with the source line, surfaced to the user.
public struct PolicyParseError: Error, LocalizedError, Equatable {
    public let message: String
    public let line: Int
    public init(message: String, line: Int) {
        self.message = message
        self.line = line
    }
    public var errorDescription: String? {
        "policy parse error at line \(line): \(message)"
    }
}

public enum LogicalOp: Sendable, Equatable { case and, or }
public enum ComparisonOp: Sendable, Equatable { case eq, neq, lt, gt, le, ge }

/// A reference to policy state: a scalar (`@name`) or a table cell
/// (`@name[keyExpr]`). Used both as an expression (read) and as an
/// assignment/count target (write).
public enum StateRef: Sendable, Equatable {
    case scalar(String)
    case table(String, PolicyExpr)
}

/// An expression in the policy language. A bare `field` in a boolean
/// position means "is set"; as a value it resolves to the event field.
public indirect enum PolicyExpr: Sendable, Equatable {
    case field(String)
    case state(StateRef)
    case stringLiteral(String)
    case numberLiteral(Int)
    case not(PolicyExpr)
    case logical(LogicalOp, PolicyExpr, PolicyExpr)
    case comparison(ComparisonOp, PolicyExpr, PolicyExpr)
    case contains(PolicyExpr, PolicyExpr)
    /// The parts of a table key, `@name[a, b]`.
    case joined([PolicyExpr])
}

/// What a window table holds for each key.
public enum WindowMeasure: Sendable, Equatable {
    case events
    case distinct(PolicyExpr)
    case total(PolicyExpr)
}

/// A statement in an event handler body.
public indirect enum PolicyStatement: Sendable, Equatable {
    /// `if <expr> { … } [else { … }]` — the else body is empty when absent.
    case ifStatement(PolicyExpr, [PolicyStatement], [PolicyStatement])
    /// `set <target> = <expr>;`
    case assign(StateRef, PolicyExpr)
    /// `count <target>;` — increments a counter (scalar or table cell).
    case count(StateRef)
    /// `count @name[key] within <seconds>;` — how many events there were.
    /// `add @name[key] <value> [within <seconds>];` — how many different values.
    /// `sum @name[key] <value> [within <seconds>];` — the total of the values.
    case window(WindowMeasure, String, PolicyExpr, seconds: Int?)
    /// `pace @name[key] [over <seconds>];` — how many times in a row an event
    /// came after the same wait. Waits of `over` seconds or less are ignored.
    case pace(String, PolicyExpr, over: Int)
    /// `notice <note> <message>;` — note and message are expressions,
    /// usually string literals but may reference fields or state.
    case notice(PolicyExpr, PolicyExpr)
}

/// A parsed policy script: a set of event handlers.
public struct PolicyScript: Sendable, Equatable {
    public struct EventHandlerDecl: Sendable, Equatable {
        public let eventName: String
        public let body: [PolicyStatement]
        public init(eventName: String, body: [PolicyStatement]) {
            self.eventName = eventName
            self.body = body
        }
    }

    public let handlers: [EventHandlerDecl]
    public init(handlers: [EventHandlerDecl]) {
        self.handlers = handlers
    }
}
