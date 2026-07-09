import ArgumentParser
import SwiftBeatCore

struct Monitor: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "monitor",
        abstract: "Analyze all supported TCP protocols at once (HTTP + TLS).",
        discussion: """
            Runs every registered protocol analyzer over one capture, \
            dispatching each connection to the right parser by server \
            port: HTTP on 80/8080/8000/8888, TLS on 443/8443. Output \
            interleaves both, tagged by type ('http' / 'tls'), and the \
            summary breaks transactions down per protocol.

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
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)
        registry.register(SSHConnectionAnalyzer.self)
        let expression = filter.isEmpty ? "tcp" : filter.joined(separator: " ")
        try await AnalysisRunner.run(
            registry: registry,
            interface: interface,
            read: read,
            filterExpression: expression,
            timeout: timeout,
            json: json,
            output: output
        )
    }
}
