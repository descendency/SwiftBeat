import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore

struct Notices: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "notice",
        abstract: "Run policy handlers over a capture and raise notices (notice.log).",
        discussion: """
            Runs one connection-aware pass, converts the event stream into
            semantic policy events (http_request, dns_request,
            ssl_established, ssh_established, login_attempt, file_hash,
            smb_request and others, connection_state_remove), and applies either the built-in
            handlers or a policy script loaded via --policy. Optionally
            loads a Zeek-style intel feed via --intel. Notices print as TSV,
            or append to a file with --notice-log. Each notice carries the
            connection UID, linking it back to conn.log.

                swiftbeat notice -r capture.pcap
                swiftbeat notice -r capture.pcap --policy policy/sample.policy
                swiftbeat notice -r capture.pcap --policy policy/detect.policy
                swiftbeat notice -r capture.pcap --intel indicators.tsv --notice-log notice.log
                sudo swiftbeat notice -i en0
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(name: .customLong("notice-log"), help: "Append notices (TSV) to this file instead of stdout.")
    var noticeLog: String?

    @Option(name: .customLong("policy"), help: "Load policy handlers from a script file instead of the built-ins.")
    var policy: String?

    @Option(name: .customLong("intel"), help: "Load a Zeek-style intel feed; raise Intel::Match notices on hits.")
    var intel: String?

    @Option(name: .customLong("max-state"), help: "Cap entries per policy state table (0 = unbounded; default 100000 on live capture).")
    var maxState: Int?

    @OptionGroup var secrets: SecretOptions

    @Argument(parsing: .remaining, help: "BPF filter expression, e.g. 'tcp port 443'.")
    var filter: [String] = []

    func validate() throws {
        switch (interface, read) {
        case (nil, nil):
            throw ValidationError("Specify a source: -i <interface> or -r <file.pcap>.")
        case (.some, .some):
            throw ValidationError("Specify only one source: -i or -r, not both.")
        default:
            break
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? nil : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let noticeLogPath = noticeLog

        // Parse any script up front so a parse error is reported before
        // capture starts (ArgumentParser prints the PolicyParseError).
        let program: PolicyProgram?
        if let policyPath = policy {
            let source = try String(contentsOfFile: policyPath, encoding: .utf8)
            program = try PolicyProgram(source: source)
        } else {
            program = nil
        }

        let intelStore = try intel.map { try IntelStore.load(path: $0) }
        // A finite pcap read is self-limiting; a live capture needs a cap
        // so address-keyed policy tables don't grow without bound.
        let stateCap = maxState ?? (read == nil ? 100_000 : 0)

        let analysis = AnalysisEngine(secrets: try secrets.read())

        if noticeLogPath == nil {
            print(Notice.logHeader)
        }

        let captureTask = Task { () -> (Int, UnreadFrames) in
            let writer = noticeLogPath.map { NoticeWriter(path: $0) }
            defer { writer?.close() }

            let engine = PolicyEngine(onNotice: { notice in
                if let writer {
                    writer.write(notice)
                } else {
                    print(notice.logLine)
                }
            }, maxTableEntries: stateCap)
            if let program {
                program.install(into: engine)
            } else {
                StandardPolicies.install(into: engine)
            }

            var bus = EventBus()
            bus.subscribe { engine.handle($0) }

            // Intel matching runs as its own bus sink, raising
            // Intel::Match notices through the same writer.
            let intelCount = Counter()
            if let intelStore {
                bus.subscribe { event in
                    for notice in intelStore.notices(for: event) {
                        if let writer { writer.write(notice) } else { print(notice.logLine) }
                        intelCount.increment()
                    }
                }
            }

            let unread: UnreadFrames
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                unread = try await analysis.run(defragmented(reader.packets()), bus: bus).unread
            } else {
                let capture = try openLiveSource(interface: interfaceName ?? "", filter: expression)
                unread = try await analysis.run(defragmented(capture.packets()), bus: bus).unread
            }
            return (engine.noticeCount + intelCount.value, unread)
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let (count, unread) = try await captureTask.value
        writeStandardError("Raised \(count) notices.")
        warn(about: unread)
    }
}

/// A tiny mutable counter shared into the capture task's serial sink.
private final class Counter: @unchecked Sendable {
    private(set) var value = 0
    func increment() { value += 1 }
}

/// Appends notice TSV lines to a file, writing the header once.
private final class NoticeWriter: @unchecked Sendable {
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

    func write(_ notice: Notice) {
        guard let fileHandle else { return }
        if !wroteHeader {
            try? fileHandle.write(contentsOf: Data((Notice.logHeader + "\n").utf8))
            wroteHeader = true
        }
        try? fileHandle.write(contentsOf: Data((notice.logLine + "\n").utf8))
    }

    func close() { try? fileHandle?.close() }
}
