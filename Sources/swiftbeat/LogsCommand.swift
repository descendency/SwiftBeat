import SwiftBeatCapture
import ArgumentParser
import Foundation
import SwiftBeatCore
import SwiftBeatZeek

struct Logs: AsyncParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Write Zeek-style typed logs (conn, http, dns, ssl, smtp, smb, ...) from a capture.",
        discussion: """
            Runs one connection-aware pass and writes a typed log per
            protocol into --log-dir: conn.log, http.log, dns.log, ssl.log,
            x509.log, ssh.log, quic.log, files.log, and weird.log, and one
            line per command in smtp.log, imap.log, pop3.log, ftp.log,
            smb.log, kerberos.log, ldap.log, mysql.log, postgresql.log,
            redis.log, sip.log, dhcp.log, ntp.log, syslog.log, coap.log,
            modbus.log, dnp3.log, bgp.log, tacacs.log, radius.log, snmp.log, ntlm.log,
            websocket.log and ftp_data.log.
            pe.log has the headers of Windows programs in files, and ocsp.log
            what was asked and answered about revoked certificates.
            rdp.log, rdpeudp.log, mqtt.log, rfb.log, irc.log, xmpp.log and
            irc_dcc_data.log are laid out in the same way.
            telnet.log, rlogin.log and rsh.log have the logins of remote
            shells, and portmapper.log, mount.log, nfs.log and rpc.log the
            calls of ONC RPC. netbios.log, ident.log, finger.log, gnutella.log
            and ncp.log follow, and bittorrent.log and bittorrent_tracker.log.
            netflow.log has the flows that routers reported with NetFlow or
            IPFIX, sflow.log the packets that switches sampled with sFlow,
            and sflow_counters.log the counters of their interfaces. Passwords are left out, but a syslog message is copied as
            it is. With --key-log, the logs include what is inside encrypted
            connections, and ssh_auth.log, ssh_channel.log, ssh_forward.log
            and sftp.log what happened inside SSH. Every line carries
            the connection UID, so a request in http.log links back to its
            conn.log record. TSV with a header by default, or JSON lines
            with --json. A protocol with no traffic leaves no file.

            --layout zeek writes the logs as Zeek 9 does: its columns, types
            and file headers, so that zeek-cut and other tools for Zeek's
            logs read them. Logs that Zeek does not have keep their columns.
            smtp.log then has one line for each message, dhcp.log one for each
            address, snmp.log one for each connection, and smb_files.log,
            smb_mapping.log and smb_cmd.log replace smb.log.
            known_modbus.log has the hosts that speak Modbus, and
            modbus_register_change.log the registers whose values changed.

                swiftbeat logs -r capture.pcap
                swiftbeat logs -r capture.pcap --log-dir ./out --json
                swiftbeat logs -r capture.pcap --eve eve.json
                swiftbeat logs -r capture.pcap --layout zeek --log-dir ./out
                swiftbeat logs -r capture.pcap --extract-dir ./files
                sudo swiftbeat logs -i en0 tcp
            """
    )

    @Option(name: .shortAndLong, help: "Live-capture from this interface (see 'swiftbeat interfaces').")
    var interface: String?

    @Option(name: [.customShort("r"), .customLong("read")], help: "Read packets from a .pcap file.")
    var read: String?

    @Option(name: .customLong("log-dir"), help: "Directory to write logs into (created if needed).")
    var logDir: String = "."

    @Flag(help: "Write logs as JSON lines instead of TSV.")
    var json = false

    @Option(help: "Columns of the logs: swiftbeat, or zeek for those of Zeek 9, which zeek-cut can read.")
    var layout: LogLayout = .swiftbeat

    @Option(
        name: .customLong("local-net"),
        help: "A local network for local_orig and local_resp of --layout zeek, such as 198.51.100.0/24. Repeat it for more. Private networks are always local.")
    var localNetworks: [String] = []

    @Option(name: .customLong("eve"), help: "Also write a Suricata-style EVE JSON file (http/dns/tls/flow events).")
    var eve: String?

    @Option(
        name: .customLong("extract-dir"),
        help: ArgumentHelp(
            "Also save the files that connections carry into this directory.",
            discussion: """
                Their names have the protocol and the fuid of files.log, never a name from the network. \
                They can be malware: do not open them on a computer that matters.
                """))
    var extractDirectory: String?

    @Option(name: .customLong("extract-limit"), help: "The most megabytes to save of one file.")
    var extractLimit = 100

    @Option(name: .customLong("extract-total"), help: "The most megabytes to save in all.")
    var extractTotal = 10_240

    @OptionGroup var secrets: SecretOptions

    @Argument(parsing: .remaining, help: "BPF filter expression, e.g. 'tcp port 443'.")
    var filter: [String] = []

    func validate() throws {
        switch (interface, read) {
        case (nil, nil):
            throw ValidationError("Specify a source: -i <interface> or -r <file.pcap>.")
        case (.some, .some):
            throw ValidationError("Specify only one source: -i or -r, not both.")
        default:
            break
        }
        if extractLimit < 1 || extractTotal < 1 || max(extractLimit, extractTotal) > 1 << 40 {
            throw ValidationError("--extract-limit and --extract-total need at least 1 megabyte.")
        }
        if LocalNetworks(localNetworks) == nil {
            throw ValidationError("--local-net needs networks such as 198.51.100.0/24 or 2001:db8::/32.")
        }
    }

    func run() async throws {
        let expression = filter.isEmpty ? nil : filter.joined(separator: " ")
        let interfaceName = interface
        let filePath = read
        let directory = logDir
        let format: LogFormat = json ? .json : .tsv
        let evePath = eve
        let layout = layout
        let local = (LocalNetworks(localNetworks) ?? .standard).adding(.standard)

        // The logging pass is the one that also writes weird.log, so it
        // turns on the per-packet anomaly detection the other commands skip.
        let files = try extractDirectory.map { directory in
            try FileStore(
                directory: directory, limits: .init(bytesPerFile: extractLimit << 20, totalBytes: extractTotal << 20))
        }
        let analysis = AnalysisEngine(
            weirdDetection: true, secrets: try secrets.read(), files: files)

        let captureTask = Task { () -> (LogSet.Counts, UnreadFrames) in
            let logs = LogSet(
                directory: directory, format: format, evePath: evePath, layout: layout, localNetworks: local)
            defer { logs.close() }

            let unread: UnreadFrames
            if let filePath {
                let reader = try openFileSource(path: filePath, filter: expression)
                unread = try await analysis.run(defragmented(reader.packets()), logs: logs).unread
            } else {
                let capture = try openLiveSource(interface: interfaceName ?? "", filter: expression)
                unread = try await analysis.run(defragmented(capture.packets()), logs: logs).unread
            }
            logs.finish()
            return (logs.totals, unread)
        }

        let sigintSource = installInterruptHandler(cancelling: captureTask)
        defer { sigintSource.cancel() }

        let (counts, unread) = try await captureTask.value
        let protocols = counts.protocols.sorted { $0.key < $1.key }
            .map { ", \($0.value) \($0.key)" }.joined()
        let exports = [("netflow", counts.netflow), ("sflow", counts.sflow), ("sflow_counters", counts.sflowCounters)]
            .filter { $0.1 > 0 }.map { ", \($0.1) \($0.0)" }.joined()
        var summary = "Wrote \(counts.conn) conn, \(counts.http) http, "
            + "\(counts.dns) dns, \(counts.ssl) ssl, \(counts.x509) x509, "
            + "\(counts.ssh) ssh, \(counts.quic) quic, \(counts.files) files, \(counts.weird) weird\(exports)\(protocols) records to \(directory)."
        if let evePath { summary += " \(counts.eve) EVE events to \(evePath)." }
        if let files {
            summary += " Saved \(files.savedFiles.total) files to \(files.directory)"
            if files.savedFiles.cutOff > 0 { summary += ", \(files.savedFiles.cutOff) of them only in part" }
            if files.unsavedFiles > 0 { summary += ", and could not save \(files.unsavedFiles)" }
            summary += "."
        }
        writeStandardError(summary)
        warn(about: unread)
    }
}

extension LogLayout: ExpressibleByArgument {}
