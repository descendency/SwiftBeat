import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore
import SwiftBeatZeek
import SwiftBeatDetect

struct Ids: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "ids",
        abstract: "Match rules against traffic and emit alerts.",
        discussion: """
            Loads a Suricata-style rules file and matches traffic against
            it on two paths: packet headers and raw payload content, and
            app-layer transactions with content on sticky buffers like
            http.uri, dns.query, tls.sni and ssh.software. A rule can name
            any protocol that SwiftBeat analyzes, such as ssh or smb. A
            pass rule suppresses the alerts of other rules. Rules with an
            uninterpreted keyword (byte_test, isdataat, …) are loaded but
            sit out, so alerts carry no unchecked-constraint false
            positives. flowbits/flowint state is tracked across a flow.

            $HOME_NET defaults to RFC1918; override with --home-net.
            Alerts print to stdout (fast.log style, or JSON with --json);
            the summary goes to stderr.

                swiftbeat ids -r capture.pcap -S rules.rules
                swiftbeat ids -r capture.pcap -S rules.rules --home-net 10.0.0.0/8
                swiftbeat ids -r capture.pcap -S rules.rules --eve --output-file eve.json
                sudo swiftbeat ids -i en0 -S rules.rules --json
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface.")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(name: [.customShort("S"), .customLong("rules")], help: "Path to a Suricata-style rules file (repeatable).")
    var rules: [String]

    @Option(name: .customLong("home-net"), help: "Comma-separated CIDRs for $HOME_NET (default: RFC1918).")
    var homeNet: String?

    @Flag(help: "Emit alerts as JSON lines instead of text.")
    var json = false

    @Flag(help: "Emit alerts as Suricata EVE JSON (eve.json alert events).")
    var eve = false

    @Option(name: .customLong("output-file"), help: "Also write alerts as JSON lines to this file.")
    var outputFile: String?

    @Option(name: .customLong("conn-log"), help: "Also write Zeek-style conn.log (TSV) to this file.")
    var connLog: String?

    @Option(name: .customLong("fast-log"), help: "Also write Suricata-style fast.log alerts to this file.")
    var fastLog: String?

    @Option(name: .customLong("classification"), help: "Load a Suricata classification.config for alert categories.")
    var classification: String?

    @Option(name: .customLong("notice-log"), help: "Also write Zeek-style notice.log entries (one per alert) to this file.")
    var noticeLog: String?

    @Option(name: .customLong("notice-layout"), help: "The columns of --notice-log: swiftbeat, or zeek for those of Zeek.")
    var noticeLayout: LogLayout = .swiftbeat

    @Option(
        name: .customLong("suppress-for"),
        help: "Do not repeat an entry of --notice-log for this many seconds. 0 repeats all. Default: 3600 with --notice-layout zeek, as in Zeek, otherwise 0.")
    var suppressFor: Double?

    @Flag(name: .customLong("quiet"), help: "Suppress console alerts (use with --output-file).")
    var quiet = false

    @Flag(help: "Print rule-loading and per-signature statistics.")
    var stats = false

    @OptionGroup var secrets: SecretOptions

    func validate() throws {
        switch (interface, read) {
        case (nil, nil): throw ValidationError("Specify a source: -i <interface> or -r <file.pcap>.")
        case (.some, .some): throw ValidationError("Specify only one source: -i or -r, not both.")
        default: break
        }
        if rules.isEmpty { throw ValidationError("Specify at least one rules file with -S <file>.") }
    }

    func run() async throws {
        let ruleSet = try RuleSet.load(paths: rules)
        var variables = VariableTable.standard
        if let homeNet {
            variables.addresses["HOME_NET"] = try Self.parseHomeNet(homeNet)
        }
        let engine = DetectionEngine(rules: ruleSet.rules, variables: variables)

        let analysis = AnalysisEngine(secrets: try secrets.read())

        let inactive = engine.stats.inactiveRules
        writeStandardError(
            "Loaded \(ruleSet.rules.count) rules (\(ruleSet.errors.count) parse errors); "
            + "\(engine.stats.packetRules) packet + \(engine.stats.transactionRules) transaction rules active."
            + (inactive > 0 ? " \(inactive) rules use a keyword or protocol that is not supported, and will not match." : "")
        )
        if stats { printLoadStats(engine.stats) }

        let jsonOutput = json
        let eveOutput = eve
        let quietOutput = quiet
        let outputPath = outputFile
        let connLogPath = connLog
        let fastLogPath = fastLog
        let noticeLogPath = noticeLog
        let (noticeLayout, suppressFor) = (noticeLayout, suppressFor)
        let readPath = read
        let iface = interface
        let classifications = try classification.map { try ClassificationConfig.load(path: $0) }
            ?? ClassificationConfig()

        // sid → threshold/detection_filter spec, for rate limiting at emit.
        let thresholds = Dictionary(
            ruleSet.rules.compactMap { rule in rule.thresholdSpec.map { (rule.meta.sid, $0) } },
            uniquingKeysWith: { first, _ in first }
        )

        let captureTask = Task { () -> Summary in
            let collector = AlertCollector(
                json: jsonOutput, eve: eveOutput, quiet: quietOutput,
                outputPath: outputPath, fastLogPath: fastLogPath,
                noticeWriter: noticeLogPath.map {
                    NoticeWriter(path: $0, layout: noticeLayout, suppressingFor: suppressFor)
                },
                thresholds: thresholds, classifications: classifications
            )
            defer { collector.close() }
            let connWriter = connLogPath.map { ConnLogWriter(path: $0) }
            defer { connWriter?.close() }

            // Cross-rule `flowbits` state, shared across both detection
            // paths for the life of the run and keyed by flow. Bounded on
            // live captures and evicted as each connection closes.
            let flowbits = FlowbitStore(maxFlows: readPath == nil ? 100_000 : 0)

            // The detection engine subscribes to the bus like any sink;
            // it sees a connection-correlated stream, unchanged itself.
            var bus = EventBus()
            bus.subscribe { event in
                switch event {
                case .packet(let inspection):
                    for alert in engine.inspect(inspection, flowbits: flowbits) { collector.emit(alert) }
                case .transaction(let txEvent, let date):
                    guard let tx = InspectableTransaction(event: txEvent) else { return }
                    for alert in engine.inspect(tx, at: date, flowbits: flowbits) { collector.emit(alert) }
                case .connection(let record):
                    flowbits.remove(FlowKey(connection: record))
                    connWriter?.write(record)
                case .weird:
                    break  // weird.log is written by `swiftbeat logs`
                }
            }

            // Content split across TCP segments, unless no rule needs it.
            let streams = engine.makeStreamInspector()
            var streamHandler: (@Sendable (TCPStreamEvent, Date) -> Void)?
            if engine.stats.streamRules > 0 {
                streamHandler = { event, date in
                    for alert in streams.inspect(event, at: date, flowbits: flowbits) {
                        collector.emit(alert)
                    }
                }
            }

            let engineStats: AnalysisEngine.Summary
            if let readPath {
                let reader = try openFileSource(path: readPath, filter: nil)
                engineStats = try await analysis.run(
                    defragmented(reader.packets()), bus: bus, streamHandler: streamHandler)
            } else {
                let capture = try openLiveSource(interface: iface ?? "", filter: nil)
                engineStats = try await analysis.run(
                    defragmented(capture.packets()), bus: bus, streamHandler: streamHandler)
                if let loss = captureLossReport(for: capture) {
                    writeStandardError(loss.summaryText)
                }
            }

            return Summary(
                packets: engineStats.packets,
                inspected: engineStats.inspected,
                transactions: engineStats.transactions,
                connections: engineStats.connections,
                unread: engineStats.unread,
                alerts: collector.alerts,
                suppressed: collector.suppressed,
                perSid: collector.perSid
            )
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let summary = try await captureTask.value
        writeStandardError(summary.text)
        warn(about: summary.unread)
        if stats { printTopSignatures(summary, ruleSet: ruleSet) }
    }

    struct Summary: Sendable {
        var packets = 0
        var inspected = 0
        var transactions = 0
        var connections = 0
        var unread = UnreadFrames()
        var alerts = 0
        var suppressed = 0
        var perSid: [Int: Int] = [:]

        var text: String {
            let base = "\(packets) packets, \(connections) connections, \(transactions) transactions, "
                + "\(alerts) alerts, \(perSid.count) distinct signatures."
            return suppressed > 0 ? base + " \(suppressed) rate-limited." : base
        }
    }

    private func printLoadStats(_ stats: DetectionEngine.Stats) {
        writeStandardError("""
              packet-path rules  : \(stats.packetRules)
              stream-path rules  : \(stats.streamRules)
              transaction rules  : \(stats.transactionRules)
              fast-pattern rules : \(stats.fastPatternRules)
              deferred (keyword) : \(stats.deferredForKeyword)
              skipped (protocol) : \(stats.skippedProtocol)
              pass rules         : \(stats.passRules)
            """)
    }

    private func printTopSignatures(_ summary: Summary, ruleSet: RuleSet) {
        guard !summary.perSid.isEmpty else { return }
        var messages: [Int: String] = [:]
        for rule in ruleSet.rules { messages[rule.meta.sid] = rule.meta.message }
        writeStandardError("\nTop signatures:")
        for (sid, count) in summary.perSid.sorted(by: { ($0.value, $1.key) > ($1.value, $0.key) }).prefix(10) {
            writeStandardError("  \(count)\t[\(sid)] \(messages[sid] ?? "")")
        }
    }

    /// Builds a $HOME_NET address spec from a comma-separated CIDR list.
    static func parseHomeNet(_ text: String) throws -> AddressSpec {
        let specs = try text.split(separator: ",").map { part -> AddressSpec in
            let token = part.trimmingCharacters(in: .whitespaces)
            guard let network = IPv4Network(token) else {
                throw ValidationError("Invalid --home-net entry: \(token)")
            }
            return .ipv4(network)
        }
        guard !specs.isEmpty else { throw ValidationError("--home-net is empty.") }
        return specs.count == 1 ? specs[0] : .list(specs)
    }
}

/// Collects and emits alerts (console + optional JSON file). A reference
/// type so the driver's callbacks mutate one instance without capturing
/// mutable local state across the async boundary.
///
/// `@unchecked Sendable` is sound here: the instance is created inside a
/// single capture task and only ever touched from that task's serial
/// callbacks, never concurrently.
private final class AlertCollector: @unchecked Sendable {
    private let json: Bool
    private let eve: Bool
    private let quiet: Bool
    private let encoder: JSONEncoder
    private let fileHandle: FileHandle?
    private let fastLogHandle: FileHandle?
    private let noticeWriter: NoticeWriter?
    private let thresholds: [Int: ThresholdSpec]
    private let classifications: ClassificationConfig
    private var gate = ThresholdGate()
    private(set) var alerts = 0
    private(set) var suppressed = 0
    private(set) var perSid: [Int: Int] = [:]

    init(
        json: Bool, eve: Bool, quiet: Bool,
        outputPath: String?, fastLogPath: String?, noticeWriter: NoticeWriter?,
        thresholds: [Int: ThresholdSpec], classifications: ClassificationConfig
    ) {
        self.json = json
        self.eve = eve
        self.quiet = quiet
        self.thresholds = thresholds
        self.classifications = classifications
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        self.encoder = encoder

        self.fileHandle = Self.openForAppend(outputPath)
        self.fastLogHandle = Self.openForAppend(fastLogPath)
        self.noticeWriter = noticeWriter
    }

    private static func openForAppend(_ path: String?) -> FileHandle? {
        guard let path else { return nil }
        let manager = FileManager.default
        if !manager.fileExists(atPath: path) {
            manager.createFile(atPath: path, contents: nil)
        }
        let handle = FileHandle(forWritingAtPath: path)
        _ = try? handle?.seekToEnd()
        return handle
    }

    func emit(_ alert: Alert) {
        // Rate-limit via threshold / detection_filter, if the rule has one.
        if let spec = thresholds[alert.sid] {
            let key = ThresholdGate.trackValue(
                spec.track, source: alert.sourceAddress, destination: alert.destinationAddress
            )
            guard gate.permit(sid: alert.sid, spec: spec, key: key, at: alert.timestampSeconds ?? 0) else {
                suppressed += 1
                return
            }
        }

        alerts += 1
        perSid[alert.sid, default: 0] += 1

        if !quiet {
            print(consoleLine(alert))
        }
        if let fileHandle, var data = encoded(alert) {
            data.append(0x0A)
            try? fileHandle.write(contentsOf: data)
        }
        if let fastLogHandle {
            let line = alert.fastLogLine(classifications: classifications) + "\n"
            try? fastLogHandle.write(contentsOf: Data(line.utf8))
        }
        noticeWriter?.write(alert.asNotice())
    }

    private func consoleLine(_ alert: Alert) -> String {
        if json || eve, let data = encoded(alert), let line = String(data: data, encoding: .utf8) {
            return line
        }
        return alert.textLine
    }

    private func encoded(_ alert: Alert) -> Data? {
        eve
            ? try? encoder.encode(EveAlert(from: alert, classifications: classifications))
            : try? encoder.encode(alert)
    }

    func close() {
        try? fileHandle?.close()
        try? fastLogHandle?.close()
        noticeWriter?.close()
    }
}

/// Writes Zeek-style `conn.log` (TSV with a header). `@unchecked
/// Sendable` for the same reason as `AlertCollector`: created inside the
/// one capture task and only touched from its serial event handler.
private final class ConnLogWriter: @unchecked Sendable {
    private let fileHandle: FileHandle?
    private var wroteHeader = false

    init(path: String) {
        let manager = FileManager.default
        if !manager.fileExists(atPath: path) {
            manager.createFile(atPath: path, contents: nil)
        }
        let handle = FileHandle(forWritingAtPath: path)
        _ = try? handle?.seekToEnd()
        self.fileHandle = handle
    }

    func write(_ record: ConnectionRecord) {
        guard let fileHandle else { return }
        if !wroteHeader {
            try? fileHandle.write(contentsOf: Data((ConnectionRecord.logHeader + "\n").utf8))
            wroteHeader = true
        }
        try? fileHandle.write(contentsOf: Data((record.logLine + "\n").utf8))
    }

    func close() { try? fileHandle?.close() }
}
