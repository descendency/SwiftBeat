import ArgumentParser
import Foundation
import SwiftBeatCore

struct Dns: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "dns",
        abstract: "Correlate DNS queries with responses into transaction events.",
        discussion: """
            Matches queries to responses by transaction ID and 5-tuple, \
            reporting each exchange with its round-trip latency. Queries \
            unanswered after --timeout seconds and responses with no \
            matching query are reported too.

            When no filter is given, 'udp port 53' is applied \
            kernel-side; pass a trailing BPF expression to override \
            (e.g. for mDNS on port 5353).

                swiftbeat dns -r capture.pcap
                sudo swiftbeat dns -i en0
                sudo swiftbeat dns -i en0 --json udp port 5353
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(help: "Report a query as unanswered after this many seconds.")
    var timeout: Int = 10

    @Flag(help: "Emit transaction events as JSON lines instead of text.")
    var json = false

    @Argument(parsing: .remaining, help: "BPF filter expression (default: 'udp port 53').")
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
        // The fragment clause keeps non-first IPv4 fragments (which
        // carry no UDP header) so the defragmenter can reassemble a
        // fragmented DNS message; non-DNS remnants are ignored after
        // reassembly anyway.
        let expression = filter.isEmpty
            ? "udp port 53 or (ip[6:2] & 0x1fff != 0)"
            : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let trackerConfiguration = DNSTransactionTracker.Configuration(
            timeout: .seconds(timeout)
        )
        let emitJSON = json

        let captureTask = Task { () -> DNSSummary in
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            let emit: (TransactionEvent) -> Void = { event in
                if emitJSON,
                   let data = try? encoder.encode(event),
                   let line = String(data: data, encoding: .utf8) {
                    print(line)
                } else {
                    print(event.textLine)
                }
            }

            let collector = DNSTransactionCollector(
                trackerConfiguration: trackerConfiguration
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
        print(summary.summaryText)
    }
}
