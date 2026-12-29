import Foundation
import Testing
@testable import SwiftBeatDetect

@Suite("Thresholding")
struct ThresholdTests {
    // MARK: Parsing

    private func rule(_ text: String) -> Rule {
        RuleSet.parse(text: text).rules[0]
    }

    @Test("threshold parses into a spec and is not deferred")
    func parseThreshold() {
        let r = rule(#"alert tcp any any -> any any (msg:"x"; threshold:type limit, track by_src, count 5, seconds 60; sid:1;)"#)
        let spec = r.thresholdSpec
        #expect(spec?.kind == .limit)
        #expect(spec?.track == .bySrc)
        #expect(spec?.count == 5)
        #expect(spec?.seconds == 60)
        // Interpreted, so the engine keeps it active rather than deferring.
        let engine = DetectionEngine(rules: [r])
        #expect(engine.stats.deferredForKeyword == 0)
    }

    @Test("detection_filter parses with its implicit kind")
    func parseDetectionFilter() {
        let r = rule(#"alert http any any -> any any (detection_filter:track by_dst, count 10, seconds 30; sid:2;)"#)
        #expect(r.thresholdSpec?.kind == .detectionFilter)
        #expect(r.thresholdSpec?.track == .byDst)
        #expect(r.thresholdSpec?.count == 10)
    }

    // MARK: Gate semantics

    @Test("limit allows count alerts per window, then resets")
    func limit() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .limit, count: 2, seconds: 60)
        let permits = (0..<4).map { gate.permit(sid: 1, spec: spec, key: "", at: Double($0)) }
        #expect(permits == [true, true, false, false])
        // New window after 60s.
        #expect(gate.permit(sid: 1, spec: spec, key: "", at: 61) == true)
    }

    @Test("threshold fires once every count matches")
    func threshold() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .threshold, count: 3, seconds: 60)
        let permits = (0..<6).map { gate.permit(sid: 1, spec: spec, key: "", at: Double($0)) }
        #expect(permits == [false, false, true, false, false, true])
    }

    @Test("both fires once per window after count matches")
    func both() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .both, count: 2, seconds: 60)
        let permits = (0..<4).map { gate.permit(sid: 1, spec: spec, key: "", at: Double($0)) }
        #expect(permits == [false, true, false, false])
    }

    @Test("detection_filter alerts on every match once count is reached")
    func detectionFilter() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .detectionFilter, count: 2, seconds: 60)
        let permits = (0..<4).map { gate.permit(sid: 1, spec: spec, key: "", at: Double($0)) }
        #expect(permits == [false, true, true, true])
    }

    @Test("Tracking keys are independent")
    func trackingKeys() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .limit, count: 1, seconds: 60)
        #expect(gate.permit(sid: 1, spec: spec, key: "10.0.0.1", at: 0) == true)
        #expect(gate.permit(sid: 1, spec: spec, key: "10.0.0.2", at: 0) == true)  // different source
        #expect(gate.permit(sid: 1, spec: spec, key: "10.0.0.1", at: 0) == false) // same source, over limit
    }

    @Test("pruneExpired drops elapsed windows while preserving active ones")
    func pruneExpired() {
        var gate = ThresholdGate()
        let spec = ThresholdSpec(kind: .limit, count: 1, seconds: 60)
        _ = gate.permit(sid: 1, spec: spec, key: "10.0.0.1", at: 0)
        _ = gate.permit(sid: 1, spec: spec, key: "10.0.0.2", at: 50)
        #expect(gate.activeWindowCount == 2)

        gate.pruneExpired(at: 65)
        #expect(gate.activeWindowCount == 1)
        // 10.0.0.2 is still inside its 60s window [50, 110).
        #expect(gate.permit(sid: 1, spec: spec, key: "10.0.0.2", at: 65) == false)
    }
}
