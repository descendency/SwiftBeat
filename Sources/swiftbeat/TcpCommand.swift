import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore

struct Tcp: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "tcp",
        abstract: "Reassemble TCP connections into ordered byte streams.",
        discussion: """
            Groups TCP segments into connections, reconstructs each \
            direction's byte stream (handling out-of-order segments, \
            retransmissions, and overlaps), and reports per-connection \
            byte counts and how each connection ended.

            Defaults to a kernel-side 'tcp' filter; a trailing BPF \
            expression overrides it. --preview shows the first N bytes \
            of each direction as ASCII, which is handy for eyeballing \
            reassembly ('GET / HTTP/1.1' and the like).

                swiftbeat tcp -r capture.pcap
                sudo swiftbeat tcp -i en0 --preview 64 tcp port 80
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(help: "Close a connection idle for this many seconds.")
    var timeout: Int = 60

    @Option(help: "Preview the first N reassembled bytes per direction as ASCII.")
    var preview: Int = 0

    @Argument(parsing: .remaining, help: "BPF filter expression (default: 'tcp').")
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
        guard preview >= 0 else {
            throw ValidationError("--preview cannot be negative.")
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? "tcp" : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let previewBytes = preview
        let idleTimeout = timeout

        let captureTask = Task { () -> (TCPSummary, [ConnectionAccumulator]) in
            // Reference-typed so the @Sendable emit closure can mutate it;
            // the engine's bus runs handlers serially in one task.
            final class Accumulators: @unchecked Sendable {
                var byID: [TCPConnectionID: ConnectionAccumulator] = [:]
                var order: [TCPConnectionID] = []
            }
            let accumulators = Accumulators()

            let emit: @Sendable (TCPStreamEvent) -> Void = { event in
                switch event {
                case .opened(let id):
                    if accumulators.byID[id] == nil {
                        accumulators.byID[id] = ConnectionAccumulator(id: id)
                        accumulators.order.append(id)
                    }
                case .data(let id, let direction, let data):
                    accumulators.byID[id]?.add(data, direction: direction, keeping: previewBytes)
                case .gap(let id, let direction, let length):
                    accumulators.byID[id]?.addGap(length, direction: direction)
                case .closed(let id, let reason):
                    accumulators.byID[id]?.close(reason)
                }
            }

            let collector = TCPReassemblyCollector(idleTimeout: .seconds(idleTimeout))
            let summary: TCPSummary
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                summary = try await collector.run(defragmented(reader.packets()), emit: emit)
            } else {
                let capture = try openLiveSource(
                    interface: interfaceName ?? "",
                    filter: expression
                )
                summary = try await collector.run(defragmented(capture.packets()), emit: emit)
            }
            return (summary, accumulators.order.compactMap { accumulators.byID[$0] })
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let (summary, connections) = try await captureTask.value
        for connection in connections {
            print(connection.reportLine)
            if previewBytes > 0 {
                connection.previewLines(width: previewBytes).forEach { print($0) }
            }
        }
        print(summary.summaryText)
        warn(about: summary.unread)
    }
}

/// Accumulates reassembled bytes and status for one connection so the
/// CLI can print a per-connection report.
private struct ConnectionAccumulator {
    let id: TCPConnectionID
    private(set) var bytesOut = 0
    private(set) var bytesIn = 0
    private(set) var gapsOut = 0
    private(set) var gapsIn = 0
    private var previewOut = Data()
    private var previewIn = Data()
    private(set) var closeReason: TCPCloseReason?

    init(id: TCPConnectionID) {
        self.id = id
    }

    mutating func add(_ data: Data, direction: TCPDirection, keeping previewLimit: Int) {
        switch direction {
        case .clientToServer:
            bytesOut += data.count
            if previewLimit > 0, previewOut.count < previewLimit {
                previewOut.append(data.prefix(previewLimit - previewOut.count))
            }
        case .serverToClient:
            bytesIn += data.count
            if previewLimit > 0, previewIn.count < previewLimit {
                previewIn.append(data.prefix(previewLimit - previewIn.count))
            }
        }
    }

    mutating func addGap(_ length: Int, direction: TCPDirection) {
        switch direction {
        case .clientToServer: gapsOut += length
        case .serverToClient: gapsIn += length
        }
    }

    mutating func close(_ reason: TCPCloseReason) {
        closeReason = reason
    }

    var reportLine: String {
        let status = closeReason?.rawValue ?? "open"
        var line = "\(id)\tout \(bytesOut) B\tin \(bytesIn) B\t\(status)"
        if gapsOut + gapsIn > 0 {
            line += "\t(gaps: \(gapsOut) out / \(gapsIn) in)"
        }
        return line
    }

    func previewLines(width: Int) -> [String] {
        var lines: [String] = []
        if !previewOut.isEmpty {
            lines.append("    → \(Self.ascii(previewOut))")
        }
        if !previewIn.isEmpty {
            lines.append("    ← \(Self.ascii(previewIn))")
        }
        return lines
    }

    /// Renders bytes as ASCII, replacing non-printable bytes with '.'.
    private static func ascii(_ data: Data) -> String {
        String(data.map { byte in
            (0x20...0x7E).contains(byte) ? Character(UnicodeScalar(byte)) : "."
        })
    }
}
