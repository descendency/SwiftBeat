import Foundation

public enum LogFormatting {
    /// Suricata `fast.log` timestamp: `MM/DD/YYYY-HH:MM:SS.ffffff`.
    public static func fastLogTimestamp(_ date: Date) -> String {
        fastLogFormatter.format(date)
    }

    private static let fastLogFormatter = LockedDateFormatter(
        dateFormat: "MM/dd/yyyy-HH:mm:ss.SSSSSS"
    )
}

/// A lock-guarded `DateFormatter` so hot logging paths reuse one ICU
/// formatter safely across threads under Swift 6 strict concurrency.
private final class LockedDateFormatter: @unchecked Sendable {
    private let lock = NSLock()
    private let formatter: DateFormatter

    init(dateFormat: String) {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = dateFormat
        self.formatter = formatter
    }

    func format(_ date: Date) -> String {
        lock.withLock { formatter.string(from: date) }
    }
}
