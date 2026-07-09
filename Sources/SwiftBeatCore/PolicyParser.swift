import Foundation

/// Recursive-descent parser. Precedence, loosest to tightest:
/// `||`, `&&`, unary `!`, then a single comparison / `contains`, then a
/// primary (parenthesized expression, string, number, or field).
struct PolicyParser {
    private let tokens: [PolicyTokenInfo]
    private var pos = 0

    static func parse(_ source: String) throws -> PolicyScript {
        let tokens = try PolicyLexer.tokenize(source)
        var parser = PolicyParser(tokens: tokens)
        return try parser.parseScript()
    }

    private init(tokens: [PolicyTokenInfo]) {
        self.tokens = tokens
    }

    // MARK: cursor

    private func peek() -> PolicyTokenInfo { tokens[pos] }

    private mutating func advance() {
        if pos < tokens.count - 1 { pos += 1 }
    }

    private func check(_ token: PolicyToken) -> Bool { peek().token == token }

    private mutating func match(_ token: PolicyToken) -> Bool {
        if check(token) { advance(); return true }
        return false
    }

    private mutating func expect(_ token: PolicyToken) throws {
        if !match(token) {
            throw error("expected \(token), found \(peek().token)")
        }
    }

    private mutating func expectIdentifier() throws -> String {
        if case .identifier(let name) = peek().token {
            advance()
            return name
        }
        throw error("expected an identifier, found \(peek().token)")
    }

    private func error(_ message: String) -> PolicyParseError {
        PolicyParseError(message: message, line: peek().line)
    }

    // MARK: grammar

    private mutating func parseScript() throws -> PolicyScript {
        var handlers: [PolicyScript.EventHandlerDecl] = []
        while !check(.eof) {
            handlers.append(try parseHandler())
        }
        return PolicyScript(handlers: handlers)
    }

    private mutating func parseHandler() throws -> PolicyScript.EventHandlerDecl {
        try expect(.event)
        let name = try expectIdentifier()
        let body = try parseBlock()
        return PolicyScript.EventHandlerDecl(eventName: name, body: body)
    }

    private mutating func parseBlock() throws -> [PolicyStatement] {
        try expect(.lbrace)
        var statements: [PolicyStatement] = []
        while !check(.rbrace) && !check(.eof) {
            statements.append(try parseStatement())
        }
        try expect(.rbrace)
        return statements
    }

    private mutating func parseStatement() throws -> PolicyStatement {
        if match(.ifKeyword) {
            let condition = try parseExpr()
            let thenBody = try parseBlock()
            var elseBody: [PolicyStatement] = []
            if match(.elseKeyword) {
                elseBody = try parseBlock()
            }
            return .ifStatement(condition, thenBody, elseBody)
        }
        if match(.setKeyword) {
            let target = try parseStateRef()
            try expect(.assign)
            let value = try parseExpr()
            try expect(.semicolon)
            return .assign(target, value)
        }
        if match(.countKeyword) {
            let target = try parseStateRef()
            try expect(.semicolon)
            return .count(target)
        }
        if match(.notice) {
            let note = try parseExpr()
            let message = try parseExpr()
            try expect(.semicolon)
            return .notice(note, message)
        }
        throw error("expected 'if', 'set', 'count', or 'notice', found \(peek().token)")
    }

    /// `@name` or `@name[keyExpr]`.
    private mutating func parseStateRef() throws -> StateRef {
        try expect(.at)
        let name = try expectIdentifier()
        if match(.lbracket) {
            let key = try parseExpr()
            try expect(.rbracket)
            return .table(name, key)
        }
        return .scalar(name)
    }

    // MARK: expressions

    private mutating func parseExpr() throws -> PolicyExpr { try parseOr() }

    private mutating func parseOr() throws -> PolicyExpr {
        var left = try parseAnd()
        while match(.or) {
            let right = try parseAnd()
            left = .logical(.or, left, right)
        }
        return left
    }

    private mutating func parseAnd() throws -> PolicyExpr {
        var left = try parseUnary()
        while match(.and) {
            let right = try parseUnary()
            left = .logical(.and, left, right)
        }
        return left
    }

    private mutating func parseUnary() throws -> PolicyExpr {
        if match(.not) {
            return .not(try parseUnary())
        }
        return try parseComparison()
    }

    private mutating func parseComparison() throws -> PolicyExpr {
        let left = try parsePrimary()
        if let op = matchComparison() {
            let right = try parsePrimary()
            return .comparison(op, left, right)
        }
        if match(.contains) {
            let right = try parsePrimary()
            return .contains(left, right)
        }
        return left
    }

    private mutating func matchComparison() -> ComparisonOp? {
        switch peek().token {
        case .eq: advance(); return .eq
        case .neq: advance(); return .neq
        case .lt: advance(); return .lt
        case .gt: advance(); return .gt
        case .le: advance(); return .le
        case .ge: advance(); return .ge
        default: return nil
        }
    }

    private mutating func parsePrimary() throws -> PolicyExpr {
        if match(.lparen) {
            let inner = try parseExpr()
            try expect(.rparen)
            return inner
        }
        if check(.at) {
            return .state(try parseStateRef())
        }
        switch peek().token {
        case .string(let value): advance(); return .stringLiteral(value)
        case .number(let value): advance(); return .numberLiteral(value)
        case .identifier(let name): advance(); return .field(name)
        default:
            throw error("expected a value, field, or '(', found \(peek().token)")
        }
    }
}
