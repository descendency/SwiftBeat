import Foundation
import SwiftFlowCore

/// The logs with one line for each command that a client sent, such as an
/// SMTP `RCPT TO`, an LDAP search or an SQL statement, and for each message
/// of syslog and BGP.
///
/// They share their first columns and differ in the named fields after them.
/// Zeek's own logs for these protocols are laid out differently: `smtp.log`,
/// for example, has one line for each message.
public enum ProtocolLog: String, Sendable, CaseIterable {
    case smtp, imap, pop3, ftp, smb, kerberos, ldap, mysql, postgresql, redis
    case sip, dhcp, ntp, syslog, coap, modbus, bgp, tacacs
    case radius, snmp
    /// The logins inside SMB, HTTP and LDAP.
    case ntlm
    case dnp3
    case mqtt, rfb, irc, xmpp
    /// The files that IRC clients send to each other.
    case ircData = "irc_dcc_data"
    /// Remote desktops, and their connections over UDP.
    case rdp, rdpeudp
    case telnet, rlogin, rsh
    /// ONC RPC, with `rpc` for the programs without a log of their own.
    case portmapper, mount, nfs, rpc
    /// Datagrams and sessions. The names are in `dns`.
    case netbios
    case ident, finger, gnutella, ncp
    case bittorrent
    case bittorrentTracker = "bittorrent_tracker"
    /// Messages of WebSocket connections.
    case websocket
    /// The file or listing of each data connection of FTP.
    case ftpData = "ftp_data"
    /// What only the keys of an SSH connection show.
    case sshAuth = "ssh_auth"
    case sshChannel = "ssh_channel"
    case sshForward = "ssh_forward"
    case sftp

    public init?(transactionType: String) {
        switch transactionType {
        case "krb5": self = .kerberos
        case "pgsql": self = .postgresql
        case "ftp-data": self = .ftpData
        case "irc-dcc-data": self = .ircData
        case "ssh-auth": self = .sshAuth
        case "ssh-channel": self = .sshChannel
        case "ssh-forward": self = .sshForward
        case "bittorrent-tracker": self = .bittorrentTracker
        default: self.init(rawValue: transactionType)
        }
    }

    /// The fields after `outcome`, by column name.
    public var fields: [(name: String, field: TransactionField)] {
        switch self {
        case .smtp: [("helo", .mailHelo), ("mailfrom", .mailFrom), ("rcptto", .mailTo)]
        case .ftp:
            [
                ("user", .ftpUser), ("command", .ftpCommand), ("arg", .ftpFilename),
                ("data_channel", .ftpDataEndpoint),
            ]
        case .smb:
            [
                ("command", .smbCommand), ("status", .smbStatus), ("dialect", .smbDialect),
                ("share", .smbShare), ("filename", .smbFilename), ("user", .ntlmUser),
                ("domain", .ntlmDomain), ("host", .ntlmWorkstation), ("target", .ntlmTargetName),
            ]
        case .kerberos:
            [
                ("client", .krbClient), ("realm", .krbRealm), ("service", .krbService),
                ("cipher", .krbCipher), ("error_code", .krbErrorCode),
            ]
        case .ldap:
            [
                ("operation", .ldapOperation), ("result", .ldapResultCode), ("user", .ldapBindDN),
                ("base", .ldapBaseDN),
            ]
        case .mysql:
            [("user", .dbUser), ("database", .dbName), ("server_version", .dbServerVersion)]
        case .postgresql: [("user", .dbUser), ("database", .dbName)]
        case .sip:
            [
                ("call_id", .sipCallID), ("from", .sipFrom), ("to", .sipTo), ("user", .sipUser),
                ("user_agent", .sipUserAgent), ("server", .sipServer),
            ]
        case .dhcp:
            [
                ("mac", .dhcpClientHardware), ("host_name", .dhcpHostName), ("vendor_class", .dhcpVendorClass),
                ("assigned_addr", .dhcpAddress), ("server", .dhcpServer), ("lease_time", .dhcpLeaseSeconds),
            ]
        case .ntp: [("stratum", .ntpStratum), ("ref_id", .ntpReference)]
        case .syslog:
            [
                ("facility", .syslogFacility), ("severity", .syslogSeverity), ("host", .syslogHost),
                ("program", .syslogProgram), ("message", .syslogMessage),
            ]
        case .coap: [("host", .coapHost), ("content_format", .coapContentFormat)]
        case .modbus: [("function", .modbusFunction), ("unit", .modbusUnit)]
        case .dnp3: [("function", .dnp3Function), ("master", .dnp3Master), ("outstation", .dnp3Outstation)]
        case .rdp:
            [
                ("cookie", .rdpCookie), ("security", .rdpSecurity), ("client_name", .rdpClientName),
                ("client_build", .rdpClientBuild), ("encryption", .rdpEncryption), ("user", .rdpUser),
            ]
        case .rdpeudp: []
        case .bgp: [("as", .bgpAS), ("peer_as", .bgpPeerAS), ("reason", .bgpReason)]
        case .ftpData: [("arg", .ftpFilename)]
        case .tacacs:
            [
                ("user", .tacacsUser), ("port", .tacacsPort), ("remote_addr", .tacacsRemoteAddress),
                ("command", .tacacsCommand), ("message", .tacacsMessage),
            ]
        case .radius:
            [
                ("user", .radiusUser), ("station", .radiusStation), ("framed_addr", .radiusAddress),
                ("tunnel_client", .radiusTunnel), ("connect_info", .radiusConnectInfo), ("reply_msg", .radiusMessage),
                ("nas", .radiusNAS), ("session", .radiusSession),
            ]
        case .snmp:
            [
                ("version", .snmpVersion), ("community", .snmpCommunity), ("user", .snmpUser),
                ("operation", .snmpOperation), ("object", .snmpObject), ("display_string", .snmpDescription),
            ]
        case .ntlm:
            [
                ("user", .ntlmUser), ("domain", .ntlmDomain), ("host", .ntlmWorkstation),
                ("target", .ntlmTargetName), ("server", .ntlmServer),
            ]
        case .mqtt: [("client_id", .mqttClientID), ("user", .mqttUser), ("version", .mqttVersion), ("topic", .mqttTopic)]
        case .rfb:
            [
                ("client_version", .rfbClientVersion), ("server_version", .rfbServerVersion),
                ("security", .rfbSecurity), ("desktop", .rfbDesktop),
            ]
        case .irc:
            [
                ("command", .ircCommand), ("nick", .ircNick), ("user", .ircUser), ("target", .ircTarget),
                ("arg", .ircFilename), ("data_channel", .ircDataEndpoint),
            ]
        case .xmpp: [("from", .xmppFrom), ("to", .xmppTo)]
        case .ircData: [("arg", .ircFilename)]
        case .telnet: [("user", .loginUser), ("terminal", .loginTerminal)]
        case .rlogin: [("user", .loginUser), ("client_user", .loginClientUser), ("terminal", .loginTerminal)]
        case .rsh: [("user", .loginUser), ("client_user", .loginClientUser), ("command", .loginCommand)]
        case .portmapper, .rpc: [("version", .rpcVersion), ("program", .rpcProgram), ("user", .rpcUser), ("host", .rpcHost)]
        case .netbios: [("source", .netbiosSource), ("destination", .netbiosDestination)]
        case .ident: [("user", .identUser), ("system", .identSystem)]
        case .finger: [("user", .fingerUser), ("host", .fingerHost)]
        case .bittorrent, .bittorrentTracker: [("info_hash", .bitTorrentHash), ("peer", .bitTorrentPeer), ("client", .bitTorrentClient)]
        case .gnutella: [("user_agent", .gnutellaAgent), ("search", .gnutellaQuery)]
        case .ncp: [("function", .ncpFunction), ("user", .ncpUser)]
        case .mount, .nfs: [("version", .rpcVersion), ("path", .rpcPath), ("user", .rpcUser), ("host", .rpcHost)]
        case .imap, .pop3, .redis, .websocket, .sshAuth, .sshChannel, .sshForward, .sftp: []
        }
    }

    public var header: String {
        ([
            "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
            "duration", "request", "response", "outcome",
        ] + fields.map(\.name) + ["details"]).joined(separator: "\t")
    }
}

/// One line of a ``ProtocolLog``.
public struct ProtocolLogRecord: Encodable, Sendable, Equatable {
    public let log: ProtocolLog
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    /// Seconds from the request to its answer.
    public var duration: Double?
    /// The command with its arguments. Passwords are replaced by `***`.
    public var request: String?
    public var response: String?
    /// `ok`, `error`, `unanswered` or `unmatched`.
    public var outcome: String
    /// The values of ``ProtocolLog/fields``, in that order.
    public var values: [String?]
    /// What else the messages say, by the names of the standards.
    public var details: ProtocolDetails?

    public init?(transaction: Transaction, time: CaptureTime) {
        guard let log = ProtocolLog(transactionType: transaction.type) else { return nil }
        self.log = log
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        duration = transaction.latency.map {
            Double($0.components.seconds) + Double($0.components.attoseconds) / 1e18
        }
        request = transaction.query
        response = transaction.response
        outcome = transaction.status.rawValue
        details = transaction.details.isEmpty ? nil : transaction.details
        values = log.fields.map { name, field in
            let text = transaction.bufferText(field)
            return name == "data_channel" ? text.map(Self.bracketed) : text
        }
    }

    /// An endpoint with brackets around an IPv6 address, which would run
    /// into the port without them.
    private static func bracketed(_ endpoint: String) -> String {
        guard !endpoint.hasPrefix("["), endpoint.filter({ $0 == ":" }).count > 1,
            let colon = endpoint.lastIndex(of: ":")
        else { return endpoint }
        return "[\(endpoint[..<colon])]\(endpoint[colon...])"
    }

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(seconds: duration)
        line.add(request)
        line.add(response)
        line.add(outcome)
        for value in values { line.add(value) }
        line.add(details)
        return line.text
    }

    private struct Key: CodingKey {
        let stringValue: String
        var intValue: Int? { nil }
        init(_ name: String) { stringValue = name }
        init?(stringValue: String) { self.stringValue = stringValue }
        init?(intValue: Int) { nil }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: Key.self)
        try container.encode(ts, forKey: Key("ts"))
        try container.encodeIfPresent(uid, forKey: Key("uid"))
        try container.encode(originatorAddress, forKey: Key("id.orig_h"))
        try container.encode(originatorPort, forKey: Key("id.orig_p"))
        try container.encode(responderAddress, forKey: Key("id.resp_h"))
        try container.encode(responderPort, forKey: Key("id.resp_p"))
        try container.encodeIfPresent(duration, forKey: Key("duration"))
        try container.encodeIfPresent(request, forKey: Key("request"))
        try container.encodeIfPresent(response, forKey: Key("response"))
        try container.encode(outcome, forKey: Key("outcome"))
        for (field, value) in zip(log.fields, values) {
            try container.encodeIfPresent(value, forKey: Key(field.name))
        }
        try container.encodeIfPresent(details, forKey: Key("details"))
    }
}
