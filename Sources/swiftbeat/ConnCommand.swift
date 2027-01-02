import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore

struct Conn: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Summarize traffic into Zeek-style connection records (conn.log).",
        discussion: """
            Tracks bidirectional connections and emits one record each, in
            Zeek conn.log form: the 5-tuple with a stable UID, byte and
            packet counts per direction, and a TCP-state summary
            (conn_state + history). Records print as tab-separated lines
            with a header, or as JSON lines with --json.

            A connection is emitted when it closes (both FINs, or a RST)
            or after --timeout seconds idle; everything still open at the
            end of the capture is emitted too.

                swiftbeat conn -r capture.pcap
                swiftbeat conn -r capture.pcap --json
                sudo swiftbeat conn -i en0 tcp
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(help: "Close a connection after this many seconds without packets, or five times as many if it is an established TCP connection.")
    var timeout: Int = 60

    @Flag(help: "Emit connection records as JSON lines instead of TSV.")
    var json = false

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
        guard timeout >= 1 else {
            throw ValidationError("--timeout must be at least 1 second.")
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? nil : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let emitJSON = json

        if !emitJSON {
            print(ConnectionRecord.logHeader)
        }

        let captureTask = Task { () -> ConnectionSummary in
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            let emit: @Sendable (ConnectionRecord) -> Void = { record in
                if emitJSON {
                    if let data = try? encoder.encode(record),
                       let line = String(data: data, encoding: .utf8) {
                        print(line)
                    }
                } else {
                    print(record.logLine)
                }
            }

            let collector = ConnectionCollector(inactivityTimeout: .seconds(timeout))
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                return try await collector.run(defragmented(reader.packets()), emit: emit)
            } else {
                let capture = try openLiveSource(interface: interfaceName ?? "", filter: expression)
                return try await collector.run(defragmented(capture.packets()), emit: emit)
            }
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let summary = try await captureTask.value
        writeStandardError(summary.summaryText)
        warn(about: summary.unread)
    }
}
