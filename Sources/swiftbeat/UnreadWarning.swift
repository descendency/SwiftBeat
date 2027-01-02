import SwiftBeatCore

/// Says which frames are missing from the output because nothing could read
/// them. Otherwise a capture with an unusual link type looks as if it had no
/// traffic.
func warn(about unread: UnreadFrames) {
    if let text = unread.summaryText { writeStandardError("Warning: \(text).") }
}
