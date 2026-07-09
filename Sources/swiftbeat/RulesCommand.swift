import ArgumentParser
import Foundation
import SwiftBeatDetect

struct Rules: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "rules",
        abstract: "Work with detection rules.",
        subcommands: [RulesCheck.self]
    )
}

struct RulesCheck: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "check",
        abstract: "Parse a Suricata-style rules file and report the results.",
        discussion: """
            Parses each rule, reporting how many succeeded and listing \
            the ones that failed with a reason. With --stats, also \
            breaks rules down by action and protocol and shows which \
            option keywords are used — including the ones not yet \
            interpreted, which is the coverage to-do list.

                swiftbeat rules check emerging-all.rules
                swiftbeat rules check my.rules --stats
            """
    )

    @Argument(help: "Path to a .rules file.")
    var path: String

    @Flag(help: "Show action/protocol/keyword breakdowns.")
    var stats = false

    @Option(help: "How many parse errors to list.")
    var showErrors: Int = 10

    func run() throws {
        let set = try RuleSet.load(path: path)
        let rate = set.ruleLines == 0 ? 0 : Int(Double(set.rules.count) / Double(set.ruleLines) * 100)
        print("Parsed \(set.rules.count) of \(set.ruleLines) rules (\(rate)%), \(set.errors.count) errors.")

        if stats {
            printBreakdown("By action", set.actionFrequency)
            printBreakdown("By protocol", set.protocolFrequency)
            printBreakdown("Top keywords", set.keywordFrequency, limit: 15)
            let unsupported = set.unsupportedKeywordFrequency
            if !unsupported.isEmpty {
                printBreakdown("Not yet interpreted (kept raw)", unsupported, limit: 20)
            }
        }

        if !set.errors.isEmpty {
            print("\nErrors:")
            for error in set.errors.prefix(showErrors) {
                print("  line \(error.line): \(error.reason)")
                print("    \(error.snippet)")
            }
            if set.errors.count > showErrors {
                print("  … and \(set.errors.count - showErrors) more.")
            }
        }
    }

    private func printBreakdown(_ title: String, _ counts: [String: Int], limit: Int? = nil) {
        print("\n\(title):")
        let sorted = counts.sorted { ($0.value, $1.key) > ($1.value, $0.key) }
        let shown = limit.map { Array(sorted.prefix($0)) } ?? sorted
        for (key, count) in shown {
            print("  \(count)\t\(key)")
        }
    }
}
