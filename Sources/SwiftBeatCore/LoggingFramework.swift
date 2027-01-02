import Foundation
import SwiftFlowCore
import SwiftBeatEVE
import SwiftBeatZeek

/// Output shape for the logging framework.
public enum LogFormat: String, Sendable, CaseIterable {
    case tsv
    case json
}

/// The Zeek-style logging framework. Subscribe `handle(_:)` to the
/// analysis bus and it writes one typed log per protocol — `conn.log`,
/// `http.log`, `dns.log`, `ssl.log`, `smtp.log` and so on — into a directory. Every line
/// carries the connection UID, so a request in `http.log` links back to
/// its `conn.log` record. TSV with a header by default, or JSON lines.
///
/// `@unchecked Sendable`: created inside the capture task and touched
/// only from its serial bus handler, like the alert/conn writers.
public final class LogSet: @unchecked Sendable {
    public struct Counts: Sendable, Equatable {
        public var conn = 0
        public var http = 0
        public var dns = 0
        public var ssl = 0
        public var x509 = 0
        public var ssh = 0
        public var weird = 0
        public var files = 0
        public var quic = 0
        public var eve = 0
        /// Flows that NetFlow and IPFIX exporters reported.
        public var netflow = 0
        /// Packets that switches sampled with sFlow, and their counters.
        public var sflow = 0
        public var sflowCounters = 0
        /// Lines of the command logs, such as `smtp`, by log name.
        public var protocols: [String: Int] = [:]
        public init() {}
    }

    private let format: LogFormat
    private let writers: [String: LogFileWriter]
    /// Suricata-style EVE JSON — all event types interleaved into one
    /// NDJSON file. Nil unless an EVE path was requested.
    private let eveWriter: LogFileWriter?
    private let encoder: JSONEncoder
    private var counts = Counts()

    private var layout: ZeekLayout?

    /// - Parameter localNetworks: who is local, for the logs of `.zeek`.
    public init(
        directory: String, format: LogFormat = .tsv, evePath: String? = nil, layout: LogLayout = .swiftbeat,
        localNetworks: LocalNetworks = .standard
    ) {
        self.format = format
        self.layout = layout == .zeek ? ZeekLayout(localNetworks: localNetworks) : nil
        if !directory.isEmpty {
            try? FileManager.default.createDirectory(
                atPath: directory, withIntermediateDirectories: true
            )
        }
        func path(_ name: String) -> String {
            directory.isEmpty ? "\(name).log" : "\(directory)/\(name).log"
        }
        let wantsHeader = format == .tsv
        let names = ["conn", "http", "dns", "ssl", "x509", "ssh", "quic", "weird", "files", "netflow", "sflow", "sflow_counters"]
            + ["pe", "ocsp"] + ProtocolLog.allCases.map(\.rawValue) + (layout == .zeek ? ZeekLayout.additionalLogs : [])
        writers = Dictionary(uniqueKeysWithValues: names.map { name in
            guard wantsHeader else { return (name, LogFileWriter(path: path(name), header: nil)) }
            guard layout == .zeek, let schema = ZeekLayout.schema(of: name) else {
                return (name, LogFileWriter(path: path(name), header: ZeekEventRenderer.header(for: name)))
            }
            return (name, LogFileWriter(
                path: path(name), header: schema.header(openedAt: Date()),
                footer: { ZeekSchema.footer(closedAt: Date()) }))
        })
        eveWriter = evePath.map { LogFileWriter(path: $0, header: nil) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        self.encoder = encoder
    }

    private let zeek = ZeekEventRenderer()
    private let eve = EveEventRenderer()

    private func line(_ row: ZeekRow) -> ZeekLine? {
        let line =
            format == .tsv
            ? ZeekLayout.schema(of: row.log).map(row.line)
            : (try? encoder.encode(row)).map { String(decoding: $0, as: UTF8.self) }
        return line.map { ZeekLine(log: row.log, line: $0) }
    }

    private func lines(for event: FlowEvent) -> [ZeekLine] {
        if let rows = layout?.rows(for: event) { return rows.compactMap(line) }
        return format == .tsv ? zeek.lines(for: event)
            : (try? zeek.jsonLines(for: event, encoder: encoder)) ?? []
    }

    /// Whether messages that nothing answers have a record too.
    var wantsMinorTransactions: Bool { layout != nil }

    public func handle(_ event: FlowEvent) {
        if let rows = layout?.overdue(at: event), !rows.isEmpty { write(rows.compactMap(line)) }
        write(lines(for: event))
        if case .transaction(let transaction, _) = event, transaction.isMinor { return }
        if let eveWriter, let lines = try? eve.jsonLines(for: event) {
            for line in lines {
                eveWriter.writeLine(line)
                counts.eve += 1
            }
        }
    }

    private func write(_ lines: [ZeekLine]) {
        for line in lines {
            writers[line.log]?.writeLine(line.line)
            switch line.log {
            case "conn": counts.conn += 1
            case "http": counts.http += 1
            case "dns": counts.dns += 1
            case "ssl": counts.ssl += 1
            case "x509": counts.x509 += 1
            case "ssh": counts.ssh += 1
            case "quic": counts.quic += 1
            case "weird": counts.weird += 1
            case "files": counts.files += 1
            case "netflow": counts.netflow += 1
            case "sflow": counts.sflow += 1
            case "sflow_counters": counts.sflowCounters += 1
            default: counts.protocols[line.log, default: 0] += 1
            }
        }
    }

    /// Writes the records that wait for more, at the end of the capture.
    public func finish() {
        if let rows = layout?.finish() { write(rows.compactMap(line)) }
    }

    public var totals: Counts { counts }

    public func close() {
        finish()
        for writer in writers.values { writer.close() }
        eveWriter?.close()
    }

}

/// A lazily-opened line writer: the file (and its TSV header) is created
/// on the first line, so a protocol with no traffic leaves no stray
/// empty log.
final class LogFileWriter: @unchecked Sendable {
    private let path: String
    private let header: String?
    /// The last line of the file.
    private let footer: (@Sendable () -> String)?
    private var handle: FileHandle?
    private var opened = false

    init(path: String, header: String?, footer: (@Sendable () -> String)? = nil) {
        self.path = path
        self.footer = footer
        self.header = header
    }

    func writeLine(_ line: String) {
        if !opened { open() }
        guard let handle else { return }
        do {
            try handle.write(contentsOf: Data((line + "\n").utf8))
        } catch {
            writeStandardError("swiftbeat: log write failed for \(path): \(error)")
        }
    }

    private func open() {
        opened = true
        FileManager.default.createFile(atPath: path, contents: nil)
        handle = FileHandle(forWritingAtPath: path)
        guard let handle else {
            writeStandardError("swiftbeat: cannot open log file for writing: \(path)")
            return
        }
        if let header {
            try? handle.write(contentsOf: Data((header + "\n").utf8))
        }
    }

    func close() {
        if let footer, let handle { try? handle.write(contentsOf: Data((footer() + "\n").utf8)) }
        try? handle?.close()
        handle = nil
    }
}
