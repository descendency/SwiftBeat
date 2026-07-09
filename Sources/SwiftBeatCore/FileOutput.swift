import Foundation

/// Appends events to a file as newline-delimited JSON (one event per
/// line). An actor, so concurrent writes serialize safely.
public actor FileOutput: Output {
    private let handle: FileHandle
    private let encoder: JSONEncoder

    /// Opens (creating if needed) and appends to `path`.
    public init(path: String) throws {
        let manager = FileManager.default
        if !manager.fileExists(atPath: path) {
            guard manager.createFile(atPath: path, contents: nil) else {
                throw OutputError.cannotOpenFile(path)
            }
        }
        guard let handle = FileHandle(forWritingAtPath: path) else {
            throw OutputError.cannotOpenFile(path)
        }
        handle.seekToEndOfFile()
        self.handle = handle

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        self.encoder = encoder
    }

    public func write(_ event: TransactionEvent) async {
        guard var line = try? encoder.encode(event) else { return }
        line.append(0x0A)  // newline
        do {
            try handle.write(contentsOf: line)
        } catch {
            writeStandardError("swiftbeat: file write failed: \(error)")
        }
    }

    public func flush() async {
        try? handle.synchronize()
    }

    public func close() async {
        try? handle.synchronize()
        try? handle.close()
    }
}
