import ArgumentParser
import SwiftBeatCore

struct Monitor: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "monitor",
        abstract: "Analyze all supported TCP protocols at once (HTTP, TLS, SSH).",
        discussion: """
            Runs every registered protocol analyzer over one capture, \
            dispatching each connection by port or content-based protocol \
            detection: HTTP, TLS, and SSH. Output interleaves all protocols, \
            tagged by type ('http' / 'tls' / 'ssh'), and the summary breaks \
            transactions down per protocol.

            Defaults to a kernel-side 'tcp' filter (all TCP). --json \
            emits JSON lines.

                swiftbeat monitor -r capture.pcap
                sudo swiftbeat monitor -i en0
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(help: "Close a connection idle for this many seconds.")
    var timeout: Int = 60

    @Flag(help: "Emit transaction events as JSON lines instead of text.")
    var json = false

    @OptionGroup var output: OutputOptions

    @Argument(parsing: .remaining, help: "BPF filter expression (default: 'tcp').")
    var filter: [String] = []

    func validate() throws {
        try AnalysisRunner.validateSource(interface: interface, read: read, timeout: timeout)
    }

    func run() async throws {
        let expression = filter.isEmpty ? "tcp" : filter.joined(separator: " ")
        try await AnalysisRunner.run(
            interface: interface,
            read: read,
            filterExpression: expression,
            timeout: timeout,
            json: json,
            output: output
        )
    }
}
