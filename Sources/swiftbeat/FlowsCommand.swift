import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore

struct Flows: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Aggregate packets into bidirectional flows.",
        discussion: """
            Groups traffic by 5-tuple (transport, addresses, ports), \
            counting packets and bytes in each direction from the \
            initiator's perspective. Active flows are re-reported every \
            --interval seconds (cumulative counts); a flow idle for \
            --timeout seconds is closed and reported one final time, as \
            is everything still open when the capture ends.

                swiftbeat flows -r capture.pcap
                sudo swiftbeat flows -i en0 --json
                sudo swiftbeat flows -i en0 --interval 5 tcp port 443
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(help: "Seconds between reports of active flows.")
    var interval: Int = 10

    @Option(help: "Close a flow after this many seconds without packets.")
    var timeout: Int = 30

    @Flag(help: "Emit flow records as JSON lines instead of text.")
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
        guard interval >= 1 else {
            throw ValidationError("--interval must be at least 1 second.")
        }
        guard timeout >= 1 else {
            throw ValidationError("--timeout must be at least 1 second.")
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? nil : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let reportInterval = interval
        let flowTimeout = timeout
        let emitJSON = json

        let captureTask = Task { () -> FlowSummary in
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            let emit: @Sendable (FlowRecord) -> Void = { record in
                if emitJSON,
                   let data = try? encoder.encode(record),
                   let line = String(data: data, encoding: .utf8) {
                    print(line)
                } else {
                    print(record.textLine)
                }
            }

            let collector = FlowCollector(
                reportInterval: .seconds(reportInterval),
                timeout: .seconds(flowTimeout)
            )
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                return try await collector.run(defragmented(reader.packets()), emit: emit)
            } else {
                let capture = try openLiveSource(
                    interface: interfaceName ?? "",
                    filter: expression
                )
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
