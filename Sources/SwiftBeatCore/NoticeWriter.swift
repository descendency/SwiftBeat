import Foundation
import SwiftBeatZeek

/// Drops notices that were raised a short time before, as Zeek does.
///
/// Two notices are the same if all but their time and connection is: an hour
/// of requests from one host to another is one notice, not one per request.
public struct NoticeSuppressor: Sendable {
    /// How long a notice keeps the same one from being raised. 0 keeps none.
    public let seconds: Double
    public private(set) var suppressed = 0
    private var ends: [[String]: Double] = [:]
    private var nextSweep = 1024

    public init(seconds: Double) { self.seconds = seconds }

    /// Whether to raise the notice. Those that it suppresses do not prolong the time.
    public mutating func permits(_ notice: Notice) -> Bool {
        guard seconds > 0 else { return true }
        let key = [
            notice.note, notice.message, notice.subject ?? "", notice.sourceAddress ?? "",
            notice.destinationAddress ?? "",
        ]
        if let end = ends[key], notice.ts < end {
            suppressed += 1
            return false
        }
        if ends.count >= nextSweep {
            ends = ends.filter { $0.value > notice.ts }
            nextSweep = max(1024, ends.count * 2)
        }
        ends[key] = notice.ts + seconds
        return true
    }
}

/// Appends notices to a file, or prints them if there is none.
public final class NoticeWriter: @unchecked Sendable {
    private let handle: FileHandle?
    private let isPrinting: Bool
    private let layout: LogLayout
    private var suppressor: NoticeSuppressor
    private var wroteHeader = false
    public private(set) var written = 0
    public var suppressed: Int { suppressor.suppressed }

    /// `suppressingFor` is in seconds. `nil` is an hour with Zeek's layout, as
    /// in Zeek, and nothing otherwise.
    public init(path: String?, layout: LogLayout = .swiftbeat, suppressingFor seconds: Double? = nil) {
        self.layout = layout
        suppressor = NoticeSuppressor(seconds: seconds ?? (layout == .zeek ? 3600 : 0))
        isPrinting = path == nil
        guard let path else {
            handle = nil
            writeHeader()
            return
        }
        let manager = FileManager.default
        if !manager.fileExists(atPath: path) { manager.createFile(atPath: path, contents: nil) }
        handle = FileHandle(forWritingAtPath: path)
        _ = try? handle?.seekToEnd()
    }

    public func write(_ notice: Notice) {
        guard suppressor.permits(notice) else { return }
        written += 1
        writeHeader()
        put(layout == .zeek ? notice.zeekRow(suppressedFor: suppressor.seconds).line(Self.schema) : notice.logLine)
    }

    public func close() {
        if layout == .zeek, wroteHeader { put(ZeekSchema.footer(closedAt: Date())) }
        try? handle?.close()
    }

    private static let schema = ZeekLayout.schema(of: "notice")!

    private func writeHeader() {
        guard !wroteHeader else { return }
        wroteHeader = true
        put(layout == .zeek ? Self.schema.header(openedAt: Date()) : Notice.logHeader)
    }

    private func put(_ line: String) {
        if isPrinting { print(line) } else { try? handle?.write(contentsOf: Data((line + "\n").utf8)) }
    }
}
