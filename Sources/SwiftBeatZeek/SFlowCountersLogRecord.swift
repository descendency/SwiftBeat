import Foundation
import SwiftFlowCore

/// One `sflow_counters.log` line: counters that a switch sent with sFlow. Zeek has
/// no such log.
public struct SFlowCountersLogRecord: Codable, Sendable, Equatable {
    /// When the counters arrived.
    public var ts: Double
    /// The connection that carried them.
    public var uid: String?
    public var exporter: String
    /// The address by which the device names itself.
    public var agent: String
    public var subAgent: UInt32
    /// Seconds since the start of the device.
    public var uptime: Double
    /// `interface`, `vlan` or `entity`.
    public var sourceType: String
    public var sourceIndex: UInt32
    public var interface: UInt32?
    public var name: String?
    /// Bits per second.
    public var speed: UInt64?
    public var duplex: String?
    /// `up`, `down`, or `disabled` if somebody turned the interface off.
    public var state: String?
    public var inBytes: UInt64?
    public var inUnicast: UInt32?
    public var inMulticast: UInt32?
    public var inBroadcast: UInt32?
    public var inDiscards: UInt32?
    public var inErrors: UInt32?
    public var outBytes: UInt64?
    public var outUnicast: UInt32?
    public var outMulticast: UInt32?
    public var outBroadcast: UInt32?
    public var outDiscards: UInt32?
    public var outErrors: UInt32?
    public var details: ProtocolDetails?

    private enum CodingKeys: String, CodingKey, CaseIterable {
        case ts, uid, exporter, agent
        case subAgent = "sub_agent"
        case uptime
        case sourceType = "source_type"
        case sourceIndex = "source_index"
        case interface, name, speed, duplex, state
        case inBytes = "in_bytes"
        case inUnicast = "in_unicast"
        case inMulticast = "in_multicast"
        case inBroadcast = "in_broadcast"
        case inDiscards = "in_discards"
        case inErrors = "in_errors"
        case outBytes = "out_bytes"
        case outUnicast = "out_unicast"
        case outMulticast = "out_multicast"
        case outBroadcast = "out_broadcast"
        case outDiscards = "out_discards"
        case outErrors = "out_errors"
        case details
    }

    /// The columns have the names and the order of the keys.
    public static let logHeader = CodingKeys.allCases.map(\.rawValue).joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(uid)
        line.add(exporter)
        line.add(agent)
        line.add(Int(subAgent))
        line.add(seconds: uptime)
        line.add(sourceType)
        line.add(Int(sourceIndex))
        line.add(interface.map(Int.init))
        line.add(name)
        line.add(speed.map(String.init))
        line.add(duplex)
        line.add(state)
        line.add(inBytes.map(String.init))
        for count in [inUnicast, inMulticast, inBroadcast, inDiscards, inErrors] { line.add(count.map(Int.init)) }
        line.add(outBytes.map(String.init))
        for count in [outUnicast, outMulticast, outBroadcast, outDiscards, outErrors] { line.add(count.map(Int.init)) }
        line.add(details)
        return line.text
    }

    public init(counters: ExportedCounters, time: CaptureTime) {
        ts = time.wallClock.timeIntervalSince1970
        uid = counters.uid
        exporter = counters.exporter.address.description
        agent = counters.agent
        subAgent = counters.subAgent
        uptime = counters.uptimeSeconds
        sourceType = counters.sourceType
        sourceIndex = counters.sourceIndex
        details = counters.details
        guard let values = counters.interface else { return }
        interface = values.index
        name = values.name
        speed = values.speed
        duplex = values.duplex
        state = !values.isEnabled ? "disabled" : values.isUp ? "up" : "down"
        inBytes = values.inBytes
        inUnicast = values.inUnicast
        inMulticast = values.inMulticast
        inBroadcast = values.inBroadcast
        inDiscards = values.inDiscards
        inErrors = values.inErrors
        outBytes = values.outBytes
        outUnicast = values.outUnicast
        outMulticast = values.outMulticast
        outBroadcast = values.outBroadcast
        outDiscards = values.outDiscards
        outErrors = values.outErrors
    }
}
