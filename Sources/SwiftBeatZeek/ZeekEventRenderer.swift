import Foundation
import SwiftFlowCore

/// One rendered Zeek log line and the log it belongs to.
public struct ZeekLine: Sendable, Equatable {
    /// The log name: `"conn"`, `"http"`, `"dns"`, `"ssl"`, `"x509"`,
    /// `"ssh"`, `"files"`, `"pe"`, `"ocsp"`, `"weird"`, `"netflow"`, `"sflow"`,
    /// `"sflow_counters"`, or the name of a ``ProtocolLog``.
    public let log: String
    public let line: String

    public init(log: String, line: String) {
        self.log = log
        self.line = line
    }
}

/// Renders SwiftFlow's bus events into Zeek-style TSV lines — the glue that
/// makes a `FlowEngine` + `FlowEventBus` pipeline emit a Zeek log set with
/// one subscription:
///
/// ```swift
/// let renderer = ZeekEventRenderer()
/// bus.subscribe { event in
///     for line in renderer.lines(for: event) { write(line) }
/// }
/// ```
public struct ZeekEventRenderer: Sendable {
    public init() {}

    /// The header line for a log name, or nil for an unknown log.
    public static func header(for log: String) -> String? {
        switch log {
        case "conn": ConnLogRecord.logHeader
        case "http": HTTPLogRecord.logHeader
        case "dns": DNSLogRecord.logHeader
        case "ssl": SSLLogRecord.logHeader
        case "x509": X509LogRecord.logHeader
        case "ssh": SSHLogRecord.logHeader
        case "quic": QUICLogRecord.logHeader
        case "files": FilesLogRecord.logHeader
        case "pe": PELogRecord.logHeader
        case "ocsp": OCSPLogRecord.logHeader
        case "weird": WeirdLogRecord.logHeader
        // A sampled packet has the columns of a flow.
        case "netflow", "sflow": NetFlowLogRecord.logHeader
        case "sflow_counters": SFlowCountersLogRecord.logHeader
        default: ProtocolLog(rawValue: log)?.header
        }
    }

    /// The Zeek lines an event produces: flows → `conn`, transactions →
    /// their protocol log (a TLS handshake also yields one `x509` line per
    /// chain certificate), OCSP → `ocsp`, files → `files` and `pe`, weirds → `weird`. Packet events
    /// produce nothing — Zeek has no per-packet log.
    public func lines(for event: FlowEvent) -> [ZeekLine] {
        render(event) { $0.logLine }
    }

    /// Use the same typed records and dispatch for both output formats.
    public func jsonLines(for event: FlowEvent, encoder: JSONEncoder) throws -> [ZeekLine] {
        try render(event) { String(decoding: try encoder.encode($0), as: UTF8.self) }
    }

    private func render(
        _ event: FlowEvent, encode: (any ZeekRecord) throws -> String
    ) rethrows -> [ZeekLine] {
        switch event {
        case .packet, .activeFlows, .stream:
            // Zeek logs a flow once, at completion; per-packet, live-flow
            // snapshot, and raw stream events have no log of their own.
            return []

        case .flow(let flow):
            return [ZeekLine(log: "conn", line: try encode(ConnLogRecord(flow: flow)))]

        case .transaction(let transaction, let time):
            var lines: [ZeekLine] = []
            if let record = HTTPLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "http", line: try encode(record)))
            }
            if let record = DNSLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "dns", line: try encode(record)))
            }
            if let record = SSLLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "ssl", line: try encode(record)))
            }
            if let record = SSHLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "ssh", line: try encode(record)))
            }
            if let record = QUICLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "quic", line: try encode(record)))
            }
            if let record = ProtocolLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: record.log.rawValue, line: try encode(record)))
            }
            for record in X509LogRecord.records(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "x509", line: try encode(record)))
            }
            for record in OCSPLogRecord.records(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "ocsp", line: try encode(record)))
            }
            return lines

        case .file(let event):
            let program = try PELogRecord(event: event).map { ZeekLine(log: "pe", line: try encode($0)) }
            return [ZeekLine(log: "files", line: try encode(FilesLogRecord(event: event)))] + [program].compactMap { $0 }

        case .weird(let weird):
            return [ZeekLine(log: "weird", line: try encode(WeirdLogRecord(weird: weird)))]

        case .exportedFlow(let flow, let time):
            let log = flow.format == "sflow" ? "sflow" : "netflow"
            return [ZeekLine(log: log, line: try encode(NetFlowLogRecord(flow: flow, time: time)))]

        case .exportedCounters(let counters, let time):
            return [ZeekLine(log: "sflow_counters", line: try encode(SFlowCountersLogRecord(counters: counters, time: time)))]
        }
    }
}

private protocol ZeekRecord: Encodable { var logLine: String { get } }
extension ConnLogRecord: ZeekRecord {}
extension HTTPLogRecord: ZeekRecord {}
extension DNSLogRecord: ZeekRecord {}
extension SSLLogRecord: ZeekRecord {}
extension SSHLogRecord: ZeekRecord {}
extension QUICLogRecord: ZeekRecord {}
extension ProtocolLogRecord: ZeekRecord {}
extension X509LogRecord: ZeekRecord {}
extension FilesLogRecord: ZeekRecord {}
extension PELogRecord: ZeekRecord {}
extension OCSPLogRecord: ZeekRecord {}
extension WeirdLogRecord: ZeekRecord {}
extension NetFlowLogRecord: ZeekRecord {}
extension SFlowCountersLogRecord: ZeekRecord {}
