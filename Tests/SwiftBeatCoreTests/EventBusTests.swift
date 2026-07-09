import Foundation
import Testing
@testable import SwiftBeatCore

private final class Sink: @unchecked Sendable {
    var hits: [String] = []
}

@Suite("Event bus")
struct EventBusTests {
    private func record() -> ConnectionRecord {
        ConnectionRecord(
            ts: 0, uid: "C0", originatorAddress: "1.1.1.1", originatorPort: 1,
            responderAddress: "2.2.2.2", responderPort: 2, proto: "tcp",
            service: nil, duration: 0, originatorBytes: 0, responderBytes: 0,
            connectionState: "S0", history: "", originatorPackets: 0,
            originatorIPBytes: 0, responderPackets: 0, responderIPBytes: 0
        )
    }

    @Test("Publish fans out to every subscriber in subscription order")
    func fanOut() {
        let sink = Sink()
        var bus = EventBus()
        bus.subscribe { _ in sink.hits.append("a") }
        bus.subscribe { _ in sink.hits.append("b") }
        #expect(bus.subscriberCount == 2)

        bus.publish(.connection(record()))
        #expect(sink.hits == ["a", "b"])
    }

    @Test("A bus with no subscribers drops events silently")
    func noSubscribers() {
        let bus = EventBus()
        bus.publish(.connection(record()))  // must not crash
        #expect(bus.subscriberCount == 0)
    }
}
