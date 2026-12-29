import Dispatch
import Foundation
import SwiftBeatCore

/// Counts Ctrl-C presses behind a lock so the signal handler can be
/// `@Sendable` under Swift 6 strict concurrency.
private final class InterruptState: @unchecked Sendable {
    private let lock = NSLock()
    private var interrupts = 0

    func bump() -> Int {
        lock.withLock {
            interrupts += 1
            return interrupts
        }
    }
}

/// First Ctrl-C cancels the given task for a graceful stop (its result
/// is still produced); a second Ctrl-C force-exits. Note: if the
/// capture source is blocked deep in libpcap awaiting a packet,
/// cancellation may not take effect until the next packet arrives —
/// the second Ctrl-C covers that case.
///
/// The returned source must be retained; cancel it once the task
/// completes.
func installInterruptHandler<Success: Sendable>(
    cancelling task: Task<Success, Error>
) -> DispatchSourceSignal {
    signal(SIGINT, SIG_IGN)
    let state = InterruptState()
    let source = DispatchSource.makeSignalSource(
        signal: SIGINT,
        queue: DispatchQueue(label: "swiftbeat.sigint")
    )
    source.setEventHandler {
        if state.bump() == 1 {
            writeStandardError("\nStopping capture… (Ctrl-C again to force quit)")
            task.cancel()
        } else {
            exit(130)
        }
    }
    source.resume()
    return source
}
