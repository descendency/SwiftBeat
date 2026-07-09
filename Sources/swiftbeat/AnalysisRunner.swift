import ArgumentParser
import Foundation
import SwiftBeatCore

/// Shared plumbing for the registry-driven subcommands (http, tls,
/// monitor): validates the source, builds the output pipeline, wires
/// Ctrl-C, and coordinates capture with delivery.
enum AnalysisRunner {
    static func validateSource(interface: String?, read: String?, timeout: Int) throws {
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

    /// Builds the outputs requested on the command line.
    private static func buildOutputs(json: Bool, options: OutputOptions) throws -> [any Output] {
        var outputs: [any Output] = []
        if !options.quiet {
            outputs.append(ConsoleOutput(json: json))
        }
        if let path = options.outputFile {
            outputs.append(try FileOutput(path: path))
        }
        if let urlString = options.elasticsearch {
            guard let url = URL(string: urlString), url.scheme != nil else {
                throw ValidationError("Invalid --elasticsearch URL: \(urlString)")
            }
            outputs.append(ElasticsearchOutput(endpoint: url, index: options.esIndex))
        }
        return outputs
    }

    static func run(
        registry: AnalyzerRegistry,
        interface: String?,
        read: String?,
        filterExpression: String,
        timeout: Int,
        json: Bool,
        output: OutputOptions
    ) async throws {
        let outputs = try buildOutputs(json: json, options: output)
        let pipeline = OutputPipeline(outputs: outputs)
        let reassemblerConfiguration = TCPReassembler.Configuration(
            idleTimeout: .seconds(timeout)
        )

        // Capture yields events into the stream; the consumer drains it
        // into the outputs on a separate task, so a slow output backs up
        // the buffer rather than the packet pipeline.
        let (stream, continuation) = AsyncStream<TransactionEvent>.makeStream()

        let consumerTask = Task {
            await pipeline.consume(stream)
        }

        let captureTask = Task { () -> AnalysisSummary in
            defer { continuation.finish() }
            let collector = AnalysisCollector(
                registry: registry,
                reassemblerConfiguration: reassemblerConfiguration
            )
            if let read {
                let reader = try openFileSource(path: read, filter: filterExpression)
                return try await collector.run(defragmented(reader.packets())) { continuation.yield($0) }
            } else {
                let capture = try openLiveSource(
                    interface: interface ?? "",
                    filter: filterExpression
                )
                let summary = try await collector.run(defragmented(capture.packets())) { continuation.yield($0) }
                if let loss = captureLossReport(for: capture) {
                    writeStandardError(loss.summaryText)
                }
                return summary
            }
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        // Always let the consumer finish (flush + close outputs), even if
        // capture failed, before surfacing any error.
        let captureResult = await captureTask.result
        await consumerTask.value

        let summary = try captureResult.get()
        writeStandardError(summary.summaryText)
    }
}
