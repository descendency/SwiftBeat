import ArgumentParser
import SwiftBeatCore

struct Http: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "http",
        abstract: "Reassemble and correlate HTTP requests with responses.",
        discussion: """
            Reassembles TCP connections, parses HTTP/1.x on each, and \
            reports every request paired with its response and the \
            round-trip latency. Requests without a response and \
            responses without a request are reported too.

            Defaults to a kernel-side 'tcp port 80' filter; pass a \
            trailing BPF expression to watch other ports. --json emits \
            JSON lines. Note: only cleartext HTTP is parsed — HTTPS is \
            encrypted and will not decode (see 'swiftbeat tls').

                swiftbeat http -r capture.pcap
                sudo swiftbeat http -i en0
                sudo swiftbeat http -i en0 --json tcp port 8080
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

    @Argument(parsing: .remaining, help: "BPF filter expression (default: 'tcp port 80').")
    var filter: [String] = []

    func validate() throws {
        try AnalysisRunner.validateSource(interface: interface, read: read, timeout: timeout)
    }

    func run() async throws {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        let expression = filter.isEmpty ? "tcp port 80" : filter.joined(separator: " ")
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
