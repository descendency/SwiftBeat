import Foundation

/// A typed observation published on the analysis bus. Producers (the
/// analysis engine) emit these; sinks (loggers, the detection feed)
/// subscribe. This is the Zeek-style decoupling: what sees traffic is
/// separate from what decides to do about it.
public enum NetworkEvent: Sendable {
    /// One captured packet, decoded for header/payload inspection.
    case packet(PacketInspection)
    /// A completed app-layer transaction, stamped with its connection
    /// UID, plus the wall-clock time it completed.
    case transaction(TransactionEvent, Date)
    /// A connection summarized for `conn.log`.
    case connection(ConnectionRecord)
    /// A protocol anomaly for `weird.log` (bad checksum, malformed
    /// header, reassembly gap).
    case weird(WeirdRecord)
}

/// A minimal publish/subscribe bus. Handlers run synchronously in
/// subscription order within the analysis task; the bus itself is a
/// value type, so a configured copy can be handed to the engine.
public struct EventBus: Sendable {
    private var handlers: [@Sendable (NetworkEvent) -> Void] = []

    public init() {}

    public mutating func subscribe(_ handler: @escaping @Sendable (NetworkEvent) -> Void) {
        handlers.append(handler)
    }

    public func publish(_ event: NetworkEvent) {
        for handler in handlers { handler(event) }
    }

    public var subscriberCount: Int { handlers.count }
}
