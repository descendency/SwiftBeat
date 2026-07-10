/// Build-time metadata for SwiftBeat.
///
/// A caseless enum is the idiomatic Swift namespace: it can't be
/// instantiated, so it exists purely to group these constants.
public enum BuildInfo {
    /// The current SwiftBeat version, following semantic versioning.
    public static let version = "0.35.0"

    /// A single-line description used by the CLI's `--version` output.
    public static let banner = "swiftbeat \(version)"
}
