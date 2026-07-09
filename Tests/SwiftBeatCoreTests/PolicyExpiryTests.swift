import Foundation
import Testing
@testable import SwiftBeatCore

/// Phase 33: bounded policy-table state (live-capture expiry).
@Suite("Policy table expiry")
struct PolicyExpiryTests {
    @Test("An unbounded table keeps every key")
    func unbounded() {
        var state = PolicyState()  // maxTableEntries == 0
        for i in 0..<1000 {
            state.setTable("scans", key: "10.0.0.\(i)", value: .count(1))
        }
        #expect(state.tables["scans"]?.count == 1000)
    }

    @Test("A bounded table evicts the oldest keys past the cap")
    func bounded() {
        var state = PolicyState()
        state.maxTableEntries = 100
        for i in 0..<1000 {
            state.setTable("scans", key: "key\(i)", value: .count(i))
        }
        let table = state.tables["scans"]
        #expect(table?.count == 100)
        // The 100 most-recent keys survive; the oldest were evicted.
        #expect(table?["key999"] != nil)
        #expect(table?["key900"] != nil)
        #expect(table?["key899"] == nil)
        #expect(table?["key0"] == nil)
    }

    @Test("Re-touching an existing key doesn't grow the table")
    func reTouch() {
        var state = PolicyState()
        state.maxTableEntries = 10
        for _ in 0..<100 {
            state.setTable("t", key: "same", value: .count(1))
        }
        #expect(state.tables["t"]?.count == 1)
    }

    @Test("incrementTable honors the cap")
    func incrementBounded() {
        var state = PolicyState()
        state.maxTableEntries = 5
        for i in 0..<20 {
            state.incrementTable("nx", key: "src\(i)")
        }
        #expect(state.tables["nx"]?.count == 5)
        #expect(state.tables["nx"]?["src19"]?.intValue == 1)
    }

    @Test("The engine applies its configured cap through a policy run")
    func engineCap() {
        let engine = PolicyEngine(onNotice: { _ in }, maxTableEntries: 50)
        // Drive the built-in scan counter (connection_state_remove counts
        // half-open attempts per source into @scans) via many sources.
        engine.on("probe") { event, state in
            state.incrementTable("seen", key: event.string("src") ?? "?")
            return []
        }
        for i in 0..<500 {
            engine.dispatch(PolicyEvent(name: "probe", ts: 0, fields: ["src": .string("h\(i)")]))
        }
        #expect(engine.currentState.tables["seen"]?.count == 50)
    }
}
