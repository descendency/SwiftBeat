import Foundation
import SwiftPacket
import SwiftFlow

/// The unified analysis loop for the detection/logging/policy commands
/// (`ids`, `logs`, `notice`).
///
/// This is now a thin adapter over SwiftFlow's `FlowEngine`: SwiftFlow
/// decodes each packet **once** and drives flow tracking, packet
/// inspection, anomaly detection, DNS correlation, and app-layer stream
/// analysis, publishing typed events. This adapter translates each
/// SwiftFlow `FlowEvent` into SwiftBeat's `NetworkEvent` (see
/// `SwiftFlowAdapter.swift`) so the detection engine, policy layer, and
/// log renderers subscribe to the bus unchanged.
///
/// (Before SwiftFlow, SwiftBeat owned this whole stateful engine and
/// decoded each packet 4–5 times — once per consumer. The decode-once
/// win now lives in the library.)
public struct AnalysisEngine: Sendable {
    public struct Summary: Sendable {
        public var packets = 0
        public var inspected = 0
        public var transactions = 0
        public var connections = 0
    }

    private let weirdDetection: Bool

    public init(weirdDetection: Bool = false) {
        self.weirdDetection = weirdDetection
    }

    public func run<Source: AsyncSequence>(
        _ source: Source,
        bus: EventBus
    ) async throws -> Summary where Source.Element == CapturedPacket {
        var analyzers = SwiftFlow.AnalyzerRegistry()
        analyzers.register(SwiftFlow.HTTPConnectionAnalyzer.self)
        analyzers.register(SwiftFlow.TLSConnectionAnalyzer.self)
        analyzers.register(SwiftFlow.SSHConnectionAnalyzer.self)

        let engine = SwiftFlow.FlowEngine(
            analyzers: analyzers,
            configuration: .init(packetEvents: true, weirdDetection: weirdDetection)
        )

        // Count adapted packet events (SwiftFlow emits one per IP packet),
        // which is SwiftBeat's `inspected` stat.
        let inspected = InspectedCounter()
        var flowBus = SwiftFlow.FlowEventBus()
        flowBus.subscribe { flowEvent in
            guard let event = NetworkEvent(flowEvent: flowEvent) else { return }
            if case .packet = event { inspected.increment() }
            bus.publish(event)
        }

        let flowSummary = try await engine.run(source, bus: flowBus)
        return Summary(
            packets: flowSummary.packets,
            inspected: inspected.value,
            transactions: flowSummary.transactions,
            connections: flowSummary.flows
        )
    }
}

/// A tiny counter shared into the capture task's serial event handler.
/// `@unchecked Sendable` for the same reason as the CLI's sinks: created
/// and touched only from the one serial capture task.
private final class InspectedCounter: @unchecked Sendable {
    private(set) var value = 0
    func increment() { value += 1 }
}
