import Foundation

/// Output shape for the logging framework.
public enum LogFormat: String, Sendable, CaseIterable {
    case tsv
    case json
}

/// The Zeek-style logging framework. Subscribe `handle(_:)` to the
/// analysis bus and it writes one typed log per protocol — `conn.log`,
/// `http.log`, `dns.log`, `ssl.log`, `x509.log` — into a directory. Every line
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
        public var eve = 0
        public init() {}
    }

    private let format: LogFormat
    private let connWriter: LogFileWriter
    private let httpWriter: LogFileWriter
    private let dnsWriter: LogFileWriter
    private let sslWriter: LogFileWriter
    private let x509Writer: LogFileWriter
    private let sshWriter: LogFileWriter
    private let weirdWriter: LogFileWriter
    private let filesWriter: LogFileWriter
    /// Suricata-style EVE JSON — all event types interleaved into one
    /// NDJSON file. Nil unless an EVE path was requested.
    private let eveWriter: LogFileWriter?
    private let encoder: JSONEncoder
    private var counts = Counts()

    public init(directory: String, format: LogFormat = .tsv, evePath: String? = nil) {
        self.format = format
        if !directory.isEmpty {
            try? FileManager.default.createDirectory(
                atPath: directory, withIntermediateDirectories: true
            )
        }
        func path(_ name: String) -> String {
            directory.isEmpty ? "\(name).log" : "\(directory)/\(name).log"
        }
        let wantsHeader = format == .tsv
        connWriter = LogFileWriter(path: path("conn"), header: wantsHeader ? ConnectionRecord.logHeader : nil)
        httpWriter = LogFileWriter(path: path("http"), header: wantsHeader ? HTTPLogRecord.logHeader : nil)
        dnsWriter = LogFileWriter(path: path("dns"), header: wantsHeader ? DNSLogRecord.logHeader : nil)
        sslWriter = LogFileWriter(path: path("ssl"), header: wantsHeader ? SSLLogRecord.logHeader : nil)
        x509Writer = LogFileWriter(path: path("x509"), header: wantsHeader ? X509LogRecord.logHeader : nil)
        sshWriter = LogFileWriter(path: path("ssh"), header: wantsHeader ? SSHLogRecord.logHeader : nil)
        weirdWriter = LogFileWriter(path: path("weird"), header: wantsHeader ? WeirdRecord.logHeader : nil)
        filesWriter = LogFileWriter(path: path("files"), header: wantsHeader ? FilesLogRecord.logHeader : nil)
        eveWriter = evePath.map { LogFileWriter(path: $0, header: nil) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        self.encoder = encoder
    }

    public func handle(_ event: NetworkEvent) {
        switch event {
        case .packet:
            break
        case .weird(let record):
            emit(record, logLine: record.logLine, to: weirdWriter)
            counts.weird += 1
        case .connection(let record):
            emit(record, logLine: record.logLine, to: connWriter)
            counts.conn += 1
            emitEve(EveEventRecord(connection: record))
        case .transaction(let event, let date):
            switch event.type {
            case "http":
                if let record = HTTPLogRecord(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: httpWriter)
                    counts.http += 1
                }
                if let record = FilesLogRecord(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: filesWriter)
                    counts.files += 1
                }
            case "dns":
                if let record = DNSLogRecord(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: dnsWriter)
                    counts.dns += 1
                }
            case "tls":
                if let record = SSLLogRecord(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: sslWriter)
                    counts.ssl += 1
                }
                for record in X509LogRecord.records(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: x509Writer)
                    counts.x509 += 1
                }
            case "ssh":
                if let record = SSHLogRecord(event: event, date: date) {
                    emit(record, logLine: record.logLine, to: sshWriter)
                    counts.ssh += 1
                }
            default:
                break
            }
            if let eve = EveEventRecord(event: event, date: date) {
                emitEve(eve)
            }
            if let fileEve = EveEventRecord.fileinfo(event: event, date: date) {
                emitEve(fileEve)
            }
        }
    }

    public var totals: Counts { counts }

    public func close() {
        connWriter.close()
        httpWriter.close()
        dnsWriter.close()
        sslWriter.close()
        x509Writer.close()
        sshWriter.close()
        weirdWriter.close()
        filesWriter.close()
        eveWriter?.close()
    }

    /// Writes one EVE JSON line, if an EVE path was requested.
    private func emitEve(_ record: EveEventRecord) {
        guard let eveWriter,
              let data = try? encoder.encode(record),
              let line = String(data: data, encoding: .utf8)
        else { return }
        eveWriter.writeLine(line)
        counts.eve += 1
    }

    private func emit<R: Encodable>(_ record: R, logLine: String, to writer: LogFileWriter) {
        switch format {
        case .tsv:
            writer.writeLine(logLine)
        case .json:
            if let data = try? encoder.encode(record),
               let line = String(data: data, encoding: .utf8) {
                writer.writeLine(line)
            }
        }
    }
}

/// A lazily-opened line writer: the file (and its TSV header) is created
/// on the first line, so a protocol with no traffic leaves no stray
/// empty log.
final class LogFileWriter: @unchecked Sendable {
    private let path: String
    private let header: String?
    private var handle: FileHandle?
    private var opened = false

    init(path: String, header: String?) {
        self.path = path
        self.header = header
    }

    func writeLine(_ line: String) {
        if !opened { open() }
        guard let handle else { return }
        handle.write(Data((line + "\n").utf8))
    }

    private func open() {
        opened = true
        FileManager.default.createFile(atPath: path, contents: nil)
        handle = FileHandle(forWritingAtPath: path)
        if let header, let handle {
            handle.write(Data((header + "\n").utf8))
        }
    }

    func close() { try? handle?.close() }
}
