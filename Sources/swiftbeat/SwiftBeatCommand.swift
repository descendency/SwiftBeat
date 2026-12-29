import ArgumentParser
import SwiftBeatCore

// Note: this file must NOT be named main.swift — Swift disallows the
// @main attribute there. Any other filename works.

@main
struct SwiftBeatCommand: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "swiftbeat",
        abstract: "A passive network monitor, logger, and NIDS built on SwiftPacket and SwiftFlow.",
        discussion: """
            Watches live interfaces or capture files (pcap/pcapng) to produce \
            flow accounting, TCP reassembly, protocol transaction logs (Zeek \
            TSV/JSON and Suricata EVE), stateful policy notices, intel hits, \
            and Suricata-syntax intrusion detection alerts.
            """,
        version: BuildInfo.version,
        subcommands: [Sniff.self, Flows.self, Conn.self, Dns.self, Tcp.self, Http.self, Tls.self, Monitor.self, Logs.self, Notices.self, Rules.self, Ids.self, Interfaces.self]
    )
}
