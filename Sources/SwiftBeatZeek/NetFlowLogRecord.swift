import Foundation
import SwiftFlowCore

/// One `netflow.log` line: a flow that a router or probe reported with NetFlow
/// or IPFIX. In `sflow.log` it is one packet that a switch sampled with sFlow.
/// Zeek has no such logs.
public struct NetFlowLogRecord: Codable, Sendable, Equatable {
    /// When the record arrived.
    public var ts: Double
    /// The connection that carried the record.
    public var uid: String?
    public var exporter: String
    public var version: Int
    /// The part of the exporter that measured the flow.
    public var domain: UInt32
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var proto: String
    public var start: Double?
    public var end: Double?
    public var originatorPackets: UInt64?
    public var originatorBytes: UInt64?
    public var responderPackets: UInt64?
    public var responderBytes: UInt64?
    /// The TCP flags of all packets together, such as `SAPF`.
    public var originatorFlags: String?
    public var responderFlags: String?
    public var typeOfService: Int?
    public var endReason: String?
    /// The name of an interface, or its number if the exporter did not tell it.
    public var input: String?
    public var output: String?
    public var application: String?
    /// One of this many packets was counted.
    public var sampling: UInt32?
    public var details: ProtocolDetails?

    private enum CodingKeys: String, CodingKey {
        case ts, uid, exporter, version, domain
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case proto, start, end
        case originatorPackets = "orig_pkts"
        case originatorBytes = "orig_ip_bytes"
        case responderPackets = "resp_pkts"
        case responderBytes = "resp_ip_bytes"
        case originatorFlags = "orig_flags"
        case responderFlags = "resp_flags"
        case typeOfService = "tos"
        case endReason = "end_reason"
        case input, output, application, sampling, details
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "exporter", "version", "domain", "proto",
        "start", "end", "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "orig_flags", "resp_flags", "tos",
        "end_reason", "input", "output", "application", "sampling", "details",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(exporter)
        line.add(version)
        line.add(Int(domain))
        line.add(verbatim: proto)
        line.add(seconds: start)
        line.add(seconds: end)
        for count in [originatorPackets, originatorBytes, responderPackets, responderBytes] {
            line.add(count.map(String.init))
        }
        line.add(originatorFlags)
        line.add(responderFlags)
        line.add(typeOfService)
        line.add(endReason)
        line.add(input)
        line.add(output)
        line.add(application)
        line.add(sampling.map(Int.init))
        line.add(details)
        return line.text
    }

    public init(flow: ExportedFlow, time: CaptureTime) {
        ts = time.wallClock.timeIntervalSince1970
        uid = flow.uid
        exporter = flow.exporter.address.description
        version = Int(flow.version)
        domain = flow.domain
        originatorAddress = flow.source.address.description
        originatorPort = flow.source.port
        responderAddress = flow.destination.address.description
        responderPort = flow.destination.port
        proto = zeekName(flow.transport)
        start = flow.start?.timeIntervalSince1970
        end = flow.end?.timeIntervalSince1970
        originatorPackets = flow.packets
        originatorBytes = flow.bytes
        responderPackets = flow.reversePackets
        responderBytes = flow.reverseBytes
        originatorFlags = flow.tcpFlags.map(Self.letters)
        responderFlags = flow.reverseTCPFlags.map(Self.letters)
        typeOfService = flow.typeOfService.map(Int.init)
        endReason = flow.endReason
        input = flow.inputName ?? flow.input.map(String.init)
        output = flow.outputName ?? flow.output.map(String.init)
        application = flow.application
        sampling = flow.samplingInterval
        details = flow.details
    }

    private static func letters(_ flags: TCPFlagSet) -> String {
        zip("FSRPAUEC", 0...).filter { flags.rawValue & 1 << $0.1 != 0 }.map { String($0.0) }.joined()
    }
}
