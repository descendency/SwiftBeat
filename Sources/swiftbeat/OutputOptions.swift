import ArgumentParser

/// Output-destination flags shared by the analysis subcommands. Console
/// output is on by default; --output-file and --elasticsearch add
/// destinations; --quiet drops the console.
struct OutputOptions: ParsableArguments {
    @Option(
        name: .customLong("output-file"),
        help: "Also write events as newline-delimited JSON to this file."
    )
    var outputFile: String?

    @Option(
        name: .customLong("elasticsearch"),
        help: "Ship events to this Elasticsearch base URL (e.g. http://localhost:9200)."
    )
    var elasticsearch: String?

    @Option(
        name: .customLong("es-index"),
        help: "Elasticsearch index name."
    )
    var esIndex: String = "swiftbeat"

    @Flag(
        name: .customLong("quiet"),
        help: "Suppress console output (use with --output-file or --elasticsearch)."
    )
    var quiet = false
}
