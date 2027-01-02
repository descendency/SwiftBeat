import Foundation
import SwiftPacketCore
import SwiftFlowCore

/// Frames that no protocol could be read from, so the logs have nothing of them.
public typealias UnreadFrames = SwiftFlowCore.UnreadFrames

/// What opens encrypted connections, from a file of keys.
public typealias SessionSecrets = SwiftFlowCore.SessionSecrets

/// Saves the files of connections in a directory.
public typealias FileStore = SwiftFlowCore.FileStore

/// The unified analysis loop for the detection/logging/policy commands
/// (`ids`, `logs`, `notice`).
///
/// Render native observations before adapting them for policy and detection.
public struct AnalysisEngine: Sendable {
    public struct Summary: Sendable {
        public var packets = 0
        public var inspected = 0
        public var transactions = 0
        public var connections = 0
        /// Frames with a link layer or protocol that the decoder does not know.
        public var unread = UnreadFrames()
    }

    private let weirdDetection: Bool
    private let secrets: SessionSecrets
    private let files: FileStore?

    /// - Parameters:
    ///   - secrets: what opens encrypted connections. Without them, the logs
    ///     say only what the handshakes tell.
    ///   - files: where to save the files of connections. `nil` saves none.
    public init(
        weirdDetection: Bool = false, secrets: SessionSecrets = SessionSecrets(), files: FileStore? = nil
    ) {
        self.files = files
        self.weirdDetection = weirdDetection
        self.secrets = secrets
    }

    /// - Parameter streamHandler: receives the reassembled TCP streams, after
    ///   the packet that completes each piece.
    public func run<Source: AsyncSequence>(
        _ source: Source,
        bus: EventBus? = nil,
        logs: LogSet? = nil,
        streamHandler: (@Sendable (TCPStreamEvent, Date) -> Void)? = nil
    ) async throws -> Summary where Source.Element == CapturedPacket {
        let engine = SwiftFlowCore.FlowEngine(
            analyzers: standardAnalyzers(secrets: secrets, files: files),
            configuration: .init(
                quic: .init(keyLog: secrets.tls), packetEvents: bus != nil, weirdDetection: weirdDetection,
                streamEvents: streamHandler != nil, minorTransactions: logs?.wantsMinorTransactions ?? false)
        )

        // Count adapted packet events (SwiftFlow emits one per IP packet),
        // which is SwiftBeat's `inspected` stat.
        let inspected = InspectedCounter()
        var flowBus = SwiftFlowCore.FlowEventBus()
        flowBus.subscribe { flowEvent in
            if case .stream(let event, let time) = flowEvent {
                streamHandler?(event, time.wallClock)
                return
            }
            logs?.handle(flowEvent)
            if case .transaction(let transaction, _) = flowEvent, transaction.isMinor { return }
            guard let bus, let event = NetworkEvent(flowEvent: flowEvent) else { return }
            if case .packet = event { inspected.increment() }
            bus.publish(event)
        }

        let flowSummary = try await engine.run(source, bus: flowBus)
        return Summary(
            packets: flowSummary.packets,
            inspected: inspected.value,
            transactions: flowSummary.transactions,
            connections: flowSummary.flows,
            unread: flowSummary.unread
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
