import SwiftBeatCapture
import ArgumentParser
import Dispatch
import Foundation
import SwiftBeatCore

struct Sniff: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Capture packets and print one-line summaries.",
        discussion: """
            Reads from a live interface (-i, needs /dev/bpf* access — \
            run under sudo or install a ChmodBPF-style rule) or from a \
            .pcap file (-r, no privileges needed). A trailing BPF \
            expression filters kernel-side, tcpdump style:

                swiftbeat sniff -r capture.pcap
                sudo swiftbeat sniff -i en0 udp port 53
                swiftbeat sniff -r capture.pcap -c 100 tcp port 443

            Ctrl-C stops the capture and prints a summary; press it \
            twice to force-quit.
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(name: .shortAndLong, help: "Stop after this many packets.")
    var count: Int?

    @Argument(parsing: .remaining, help: "BPF filter expression, e.g. 'udp port 53'.")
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
        if let count, count < 1 {
            throw ValidationError("--count must be at least 1.")
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? nil : filter.joined(separator: " ")
        let maxPackets = count
        let interfaceName = interface
        let filePath = read

        // The capture loop runs in its own task so Ctrl-C can cancel it
        // while we await the report.
        let captureTask = Task { () -> CaptureReport in
            let sniffer = Sniffer(configuration: .init(maxPackets: maxPackets))
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                return try await sniffer.run(reader.packets()) { print($0) }
            } else {
                let capture = try openLiveSource(
                    interface: interfaceName ?? "",
                    filter: expression
                )
                let report = try await sniffer.run(capture.packets()) { print($0) }
                if let loss = captureLossReport(for: capture) {
                    writeStandardError(loss.summaryText)
                }
                return report
            }
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let report = try await captureTask.value
        print(report.summaryText)
    }
}

