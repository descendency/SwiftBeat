import Foundation
import Testing
@testable import SwiftBeatCore

/// Time windows, different values, totals and pace in the policy language.
@Suite("Policy windows")
struct PolicyWindowTests {
    private final class Sink: @unchecked Sendable { var notices: [Notice] = [] }

    private func event(_ ts: Double, _ fields: [String: PolicyValue] = [:]) -> PolicyEvent {
        PolicyEvent(name: "e", ts: ts, fields: fields.merging(["src": .string("a")]) { old, _ in old })
    }

    /// The value of `@t[src]` after each event.
    private func values(_ statement: String, _ events: [PolicyEvent]) throws -> [Int?] {
        let engine = PolicyEngine(onNotice: { _ in })
        try PolicyProgram(source: "event e { \(statement) }").install(into: engine)
        return events.map {
            engine.dispatch($0)
            return engine.currentState.tables["t"]?["a"]?.intValue
        }
    }

    @Test("A windowed count forgets events that are too old")
    func windowedCount() throws {
        let events = [0, 5, 9, 10, 14.9, 100].map { event($0) }
        #expect(try values("count @t[src] within 10;", events) == [1, 2, 3, 3, 4, 1])
    }

    @Test("Events that arrive out of order are placed by their time")
    func disorder() throws {
        // At 12 the window starts after 2, so the late event at 1 is too old.
        let events = [10, 4, 12, 1, 14, 15].map { event($0) }
        #expect(try values("count @t[src] within 10;", events) == [1, 2, 3, 3, 3, 4])
    }

    @Test("Different values count once, and leave when their last event does")
    func distinctValues() throws {
        let events = [(0.0, "x"), (1, "y"), (2, "x"), (10.5, "x"), (11.5, "z")].map {
            event($0.0, ["v": .string($0.1)])
        } + [event(12)]
        // y leaves at 11.5. The last event has no value.
        #expect(try values("add @t[src] v within 10;", events) == [1, 2, 2, 2, 2, 2])
        #expect(try values("add @t[src] v;", events) == [1, 2, 2, 2, 3, 3])
    }

    @Test("Totals follow the window")
    func totals() throws {
        let events = [(0.0, 100), (5, 20), (12, 3)].map { event($0.0, ["v": .count($0.1)]) }
            + [event(13, ["v": .string("text")])]
        #expect(try values("sum @t[src] v within 10;", events) == [100, 120, 23, 23])
    }

    @Test("Pace counts equal waits in a row, and ignores bursts")
    func pace() throws {
        let steady = [0, 60, 125, 126, 181, 245].map { event($0) }
        #expect(try values("pace @t[src] over 5;", steady) == [0, 1, 2, 2, 3, 4])
        let changing = [0, 60, 120, 300, 310, 320].map { event($0) }
        #expect(try values("pace @t[src];", changing) == [0, 1, 2, 1, 1, 2])
        // A clock that goes back is no wait.
        #expect(try values("pace @t[src];", [100, 90, 200].map { event($0) }) == [0, 0, 1])
    }

    @Test("A key with several parts keeps the parts apart")
    func keyParts() throws {
        let engine = PolicyEngine(onNotice: { _ in })
        try PolicyProgram(source: "event e { count @t[x, y] within 10; set @seen[x, y] = 1; }").install(into: engine)
        for (x, y) in [("a", "bc"), ("ab", "c"), ("a", "bc")] {
            engine.dispatch(PolicyEvent(name: "e", ts: 1, fields: ["x": .string(x), "y": .string(y)]))
        }
        #expect(engine.currentState.tables["t"]?.values.compactMap(\.intValue).sorted() == [1, 2])
        #expect(engine.currentState.tables["seen"]?.count == 2)
    }

    @Test("A cell holds a limited number of events, and a full table drops its oldest cell")
    func limits() {
        var state = PolicyState()
        for number in 0..<(PolicyState.maxWindowEvents + 50) {
            state.observe("t", key: "a", at: Double(number), value: "\(number)", within: nil)
        }
        #expect(state.tables["t"]?["a"]?.intValue == PolicyState.maxWindowEvents)

        state = PolicyState()
        state.maxTableEntries = 2
        for key in ["a", "a", "b", "c", "a"] { state.observe("t", key: key, at: 1, within: 10) }
        // The cell of "a" was dropped with its events, so it starts again.
        #expect(state.tables["t"]?.count == 2)
        #expect(state.tables["t"]?["a"]?.intValue == 1)
    }

    @Test("The new words are not reserved")
    func words() throws {
        let script = try PolicyParser.parse("event e { if within == 1 && add { set @sum[pace, over] = 2; } }")
        #expect(script.handlers.count == 1)
    }

    @Test(
        "Mistakes are reported",
        arguments: [
            "count @t within 5;", "add @t v;", "add @t[src];", "count @t[src] within 0;",
            "count @t[src] within x;", "pace @t[src] over;", "sum @t[src] v within 5", "count @t[a,];",
        ])
    func mistakes(_ statement: String) {
        #expect(throws: PolicyParseError.self) { try PolicyParser.parse("event e { \(statement) }") }
    }

    @Test("The policies in this repository can be loaded")
    func shippedPolicies() throws {
        let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("policy")
        for name in ["sample.policy", "detect.policy"] {
            let source = try String(contentsOf: folder.appendingPathComponent(name), encoding: .utf8)
            #expect(try PolicyProgram(source: source).handlerCount > 4)
        }
    }
}
