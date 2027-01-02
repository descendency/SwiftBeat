import Foundation

/// A compiled policy script. Parsing happens in `init` (so errors
/// surface early); `install` turns each event handler into a
/// `PolicyHandler` closure and registers it on the engine. The engine
/// runs these exactly as it runs Swift-written handlers — the language
/// is only a frontend that produces the same closures.
public struct PolicyProgram: Sendable {
    public let script: PolicyScript

    public init(source: String) throws {
        self.script = try PolicyParser.parse(source)
    }

    public var handlerCount: Int { script.handlers.count }

    public func install(into engine: PolicyEngine) {
        for handler in script.handlers {
            let body = handler.body
            engine.on(handler.eventName) { event, state in
                var actions: [Action] = []
                for statement in body {
                    Self.execute(statement, event, &state, &actions)
                }
                return actions
            }
        }
    }

    // MARK: interpreter

    static func execute(
        _ statement: PolicyStatement,
        _ event: PolicyEvent,
        _ state: inout PolicyState,
        _ actions: inout [Action]
    ) {
        switch statement {
        case .ifStatement(let condition, let thenBody, let elseBody):
            let branch = evalBool(condition, event, state) ? thenBody : elseBody
            for inner in branch {
                execute(inner, event, &state, &actions)
            }
        case .assign(let target, let valueExpr):
            let value = evalValue(valueExpr, event, state)
            assign(target, value, event, &state)
        case .count(let target):
            increment(target, event, &state)
        case .window(let measure, let name, let keyExpr, let seconds):
            let key = render(evalValue(keyExpr, event, state))
            switch measure {
            case .events:
                state.observe(name, key: key, at: event.ts, within: seconds)
            case .distinct(let valueExpr):
                // A missing value is not one more value.
                let value = evalValue(valueExpr, event, state)
                guard !value.isUnset else { return }
                state.observe(name, key: key, at: event.ts, value: render(value), within: seconds)
            case .total(let valueExpr):
                guard let amount = evalValue(valueExpr, event, state).intValue else { return }
                state.observe(name, key: key, at: event.ts, amount: amount, within: seconds)
            }
        case .pace(let name, let keyExpr, let seconds):
            state.pace(
                name, key: render(evalValue(keyExpr, event, state)), at: event.ts, over: Double(seconds))
        case .notice(let noteExpr, let messageExpr):
            let note = render(evalValue(noteExpr, event, state))
            let message = render(evalValue(messageExpr, event, state))
            actions.append(.notice(Notice(
                ts: event.ts,
                note: note,
                message: message,
                uid: event.uid,
                sourceAddress: event.string("id.orig_h"),
                destinationAddress: event.string("id.resp_h"),
                connection: event.connection
            )))
        }
    }

    static func assign(_ target: StateRef, _ value: PolicyValue, _ event: PolicyEvent, _ state: inout PolicyState) {
        switch target {
        case .scalar(let name):
            state.values[name] = value
        case .table(let name, let keyExpr):
            let key = render(evalValue(keyExpr, event, state))
            state.setTable(name, key: key, value: value)
        }
    }

    static func increment(_ target: StateRef, _ event: PolicyEvent, _ state: inout PolicyState) {
        switch target {
        case .scalar(let name):
            state.increment(name)
        case .table(let name, let keyExpr):
            let key = render(evalValue(keyExpr, event, state))
            state.incrementTable(name, key: key)
        }
    }

    static func readState(_ ref: StateRef, _ event: PolicyEvent, _ state: PolicyState) -> PolicyValue {
        switch ref {
        case .scalar(let name):
            return state.values[name] ?? .unset
        case .table(let name, let keyExpr):
            let key = render(evalValue(keyExpr, event, state))
            return state.tables[name]?[key] ?? .unset
        }
    }

    static func render(_ value: PolicyValue) -> String {
        value.stringValue ?? value.description
    }

    static func evalValue(_ expr: PolicyExpr, _ event: PolicyEvent, _ state: PolicyState) -> PolicyValue {
        switch expr {
        case .field(let name): event[name] ?? .unset
        case .state(let ref): readState(ref, event, state)
        case .stringLiteral(let value): .string(value)
        case .numberLiteral(let value): .count(value)
        // A separator that no value has, so that the keys "a, bc" and "ab, c" differ.
        case .joined(let parts):
            .string(parts.map { render(evalValue($0, event, state)) }.joined(separator: "\u{1F}"))
        case .not, .logical, .comparison, .contains: .bool(evalBool(expr, event, state))
        }
    }

    static func evalBool(_ expr: PolicyExpr, _ event: PolicyEvent, _ state: PolicyState) -> Bool {
        switch expr {
        case .field(let name): (event[name] ?? .unset).isTruthy
        case .state(let ref): readState(ref, event, state).isTruthy
        case .stringLiteral(let value): !value.isEmpty
        case .numberLiteral(let value): value != 0
        case .joined(let parts): parts.contains { evalBool($0, event, state) }
        case .not(let inner): !evalBool(inner, event, state)
        case .logical(.and, let left, let right): evalBool(left, event, state) && evalBool(right, event, state)
        case .logical(.or, let left, let right): evalBool(left, event, state) || evalBool(right, event, state)
        case .comparison(let op, let left, let right):
            compare(evalValue(left, event, state), evalValue(right, event, state), op)
        case .contains(let left, let right):
            (evalValue(left, event, state).stringValue ?? "").contains(evalValue(right, event, state).stringValue ?? "")
        }
    }

    static func compare(_ a: PolicyValue, _ b: PolicyValue, _ op: ComparisonOp) -> Bool {
        if a == .unset || b == .unset {
            switch op {
            case .eq: return a == b
            case .neq: return a != b
            case .lt, .gt, .le, .ge: return false
            }
        }
        if let ai = a.intValue, let bi = b.intValue {
            switch op {
            case .eq: return ai == bi
            case .neq: return ai != bi
            case .lt: return ai < bi
            case .gt: return ai > bi
            case .le: return ai <= bi
            case .ge: return ai >= bi
            }
        }
        if let ad = a.doubleValue, let bd = b.doubleValue {
            switch op {
            case .eq: return ad == bd
            case .neq: return ad != bd
            case .lt: return ad < bd
            case .gt: return ad > bd
            case .le: return ad <= bd
            case .ge: return ad >= bd
            }
        }
        let ax = a.stringValue ?? a.description
        let bx = b.stringValue ?? b.description
        switch op {
        case .eq: return ax == bx
        case .neq: return ax != bx
        case .lt: return ax < bx
        case .gt: return ax > bx
        case .le: return ax <= bx
        case .ge: return ax >= bx
        }
    }
}
