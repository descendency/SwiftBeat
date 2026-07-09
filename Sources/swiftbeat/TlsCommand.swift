import ArgumentParser
import SwiftBeatCore

struct Tls: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "tls",
        abstract: "Inspect TLS handshakes (SNI, version, cipher).",
        discussion: """
            Reassembles TCP connections and parses the cleartext TLS \
            handshake, reporting each connection's requested server name \
            (SNI) alongside the negotiated version and cipher suite. \
            Nothing is decrypted — only the ClientHello and ServerHello, \
            which travel in the clear, are inspected.

            Defaults to a kernel-side 'tcp port 443' filter; pass a \
            trailing BPF expression for other ports. --json emits JSON \
            lines.

                swiftbeat tls -r capture.pcap
                sudo swiftbeat tls -i en0
                sudo swiftbeat tls -i en0 --json tcp port 8443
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

    @Argument(parsing: .remaining, help: "BPF filter expression (default: 'tcp port 443').")
    var filter: [String] = []

    func validate() throws {
        try AnalysisRunner.validateSource(interface: interface, read: read, timeout: timeout)
    }

    func run() async throws {
        var registry = AnalyzerRegistry()
        registry.register(TLSConnectionAnalyzer.self)
        registry.register(SSHConnectionAnalyzer.self)
        let expression = filter.isEmpty ? "tcp port 443" : filter.joined(separator: " ")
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
