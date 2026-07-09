import Foundation

/// A sink for `TransactionEvent`s. Implementations buffer or forward
/// events and are driven by an `OutputPipeline` on a task separate from
/// packet capture, so a slow output never stalls the capture loop.
///
/// Outputs handle their own failures (logging to stderr) rather than
/// throwing — a monitor shouldn't die because one destination hiccuped.
public protocol Output: Sendable {
    /// Records one event. May buffer; may trigger a flush internally.
    func write(_ event: TransactionEvent) async
    /// Forces any buffered events out.
    func flush() async
    /// Flushes and releases resources. No further writes follow.
    func close() async
}

/// Writes events to standard output, as text lines or JSON lines.
public struct ConsoleOutput: Output {
    private let json: Bool

    public init(json: Bool) {
        self.json = json
    }

    public func write(_ event: TransactionEvent) async {
        if json {
            if let line = try? Self.encoder.encode(event),
               let text = String(data: line, encoding: .utf8) {
                print(text)
            }
        } else {
            print(event.textLine)
        }
    }

    public func flush() async {}
    public func close() async {}

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()
}

/// Fans a stream of transaction events out to a set of outputs, then
/// flushes and closes them when the stream ends.
///
/// The stream decouples capture from delivery: the capture loop yields
/// events (non-blocking) while this consumer, running on its own task,
/// awaits each output. A slow network output backs up the stream buffer
/// rather than the packet pipeline.
public struct OutputPipeline: Sendable {
    private let outputs: [any Output]

    public init(outputs: [any Output]) {
        self.outputs = outputs
    }

    public var isEmpty: Bool { outputs.isEmpty }

    public func consume(_ stream: AsyncStream<TransactionEvent>) async {
        for await event in stream {
            for output in outputs {
                await output.write(event)
            }
        }
        for output in outputs {
            await output.flush()
            await output.close()
        }
    }
}

/// Writes a line to standard error (for diagnostics and summaries that
/// shouldn't pollute an event stream piped from stdout).
public func writeStandardError(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

/// Errors surfaced while setting up outputs.
public enum OutputError: Error, CustomStringConvertible {
    case cannotOpenFile(String)

    public var description: String {
        switch self {
        case .cannotOpenFile(let path):
            "cannot open output file for writing: \(path)"
        }
    }
}
