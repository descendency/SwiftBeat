import ArgumentParser
import SwiftBeatCore

// Note: this file must NOT be named main.swift — Swift disallows the
// @main attribute there. Any other filename works.

@main
struct SwiftBeatCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "swiftbeat",
        abstract: "A passive network transaction monitor built on SwiftPacket.",
        discussion: """
            Phase 1: capture packets (live or from a .pcap file) and \
            print one-line summaries. Later phases add flow accounting, \
            TCP reassembly, and protocol analyzers.
            """,
        version: BuildInfo.version,
        subcommands: [Sniff.self, Flows.self, Conn.self, Dns.self, Tcp.self, Http.self, Tls.self, Monitor.self, Logs.self, Notices.self, Rules.self, Ids.self, Interfaces.self]
    )
}
