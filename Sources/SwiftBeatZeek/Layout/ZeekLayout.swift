import Foundation
import SwiftFlowCore

/// How logs are laid out.
public enum LogLayout: String, Sendable, CaseIterable {
    /// The columns of SwiftBeat, which are fewer than Zeek's and have `details`.
    case swiftbeat
    /// The columns, values and file format of Zeek 9. Logs that Zeek does not
    /// have keep SwiftBeat's columns.
    case zeek
}

/// Turns events into records with Zeek's columns.
///
/// It counts the requests of each connection for `trans_depth`, so one capture
/// needs one instance, which gets its events in order.
public struct ZeekLayout: Sendable {
    let local: LocalNetworks
    /// The requests so far of each open connection.
    private var depths: [String: Int] = [:]
    /// What is not yet complete, by connection.
    private var mails: [String: ZeekMail] = [:]
    private var transfers: [String: ZeekFTP] = [:]
    private var shares: [String: ZeekSMB] = [:]
    private var chats: [String: ZeekIRC] = [:]
    private var leases = ZeekDHCP()
    var accesses: [String: ZeekRADIUS] = [:]
    var managements: [String: ZeekSNMP] = [:]
    private var stations: [String: ZeekDNP3] = [:]
    private var modbusDevices = ZeekModbusDevices()
    /// When each certificate was last logged. Zeek logs one again after a day.
    private var certificates: [String: Double] = [:]
    private static let maxCertificates = 100_000
    private static let maxStations = 10_000

    public init(localNetworks: LocalNetworks = .standard) { local = localNetworks }

    /// The logs that Zeek has and SwiftBeat's own layout does not.
    public static let additionalLogs = ["ldap_search", "smb_files", "smb_mapping", "smb_cmd", "ntp_control", "ntp_private"]
        + ["known_modbus", "modbus_register_change"]
        + ["mqtt_connect", "mqtt_publish", "mqtt_subscribe"]

    /// The columns of a log. Those that Zeek does not have get types by name.
    public static func schema(of log: String) -> ZeekSchema? {
        if let schema = schemas[log] { return schema }
        guard let header = ZeekEventRenderer.header(for: log) else { return nil }
        return ZeekSchema(
            log,
            columns: header.split(separator: "\t").map { name in
                let type =
                    switch name {
                    case "ts": "time"
                    case "id.orig_h", "id.resp_h": "addr"
                    case "id.orig_p", "id.resp_p": "port"
                    case "duration": "interval"
                    case "details": "vector[string]"
                    default: "string"
                    }
                return (String(name), type)
            })
    }

    /// The records of an event in logs with Zeek's columns. `nil` if its logs
    /// have those of SwiftBeat.
    public mutating func rows(for event: FlowEvent) -> [ZeekRow]? {
        switch event {
        case .flow(let flow):
            depths[flow.uid] = nil
            shares[flow.uid] = nil
            chats[flow.uid] = nil
            return rest(of: flow.uid) + [connection(flow)]
        case .transaction(let transaction, let time):
            return rows(for: transaction, time)
        case .file(let event):
            let row = file(event)
            return [row] + Self.contentRows(of: event.file, at: row["ts"]?.seconds ?? 0)
        case .weird(let weird): return [Self.weird(weird)]
        default: return nil
        }
    }

    /// The records of what is over by the time of an event, because nothing
    /// followed. Belongs before its own records.
    public mutating func overdue(at event: FlowEvent) -> [ZeekRow] {
        guard case .transaction(_, let time) = event else { return [] }
        return leases.rows(at: time.wallClock.timeIntervalSince1970)
    }

    /// The records of what had no end when the capture ended.
    public mutating func finish() -> [ZeekRow] {
        leases.finish() + (mails.keys.sorted() + transfers.keys.sorted()).flatMap { rest(of: $0) }
            + (accesses.keys.sorted() + managements.keys.sorted() + stations.keys.sorted()).flatMap { rest(of: $0) }
    }

    /// The records that wait for more from a connection.
    private mutating func rest(of uid: String) -> [ZeekRow] {
        var rows: [ZeekRow] = []
        if var mail = mails.removeValue(forKey: uid) { rows += mail.finish() }
        if var transfer = transfers.removeValue(forKey: uid) { rows += transfer.finish() }
        if let access = accesses.removeValue(forKey: uid) { rows += access.rest }
        if let management = managements.removeValue(forKey: uid) { rows.append(management.finished) }
        if var station = stations.removeValue(forKey: uid) { rows += station.finish() }
        return rows
    }

    private mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow]? {
        switch transaction.type {
        case "http", "http2", "http3":
            var depth = 1
            if let uid = transaction.uid {
                depth += depths[uid] ?? 0
                depths[uid] = depth
            }
            return [Self.http(transaction, time, depth: depth)]
        case "dns": return [Self.dns(transaction, time)]
        case "tls", "dtls": return [Self.ssl(transaction, time)] + certificateRows(of: transaction, time) + stapledRows(of: transaction, time)
        case "ssh": return [ssh(transaction, time)]
        case "quic": return [Self.quic(transaction, time)] + certificateRows(of: transaction, time) + stapledRows(of: transaction, time)
        case "smtp": return mails[transaction.uid ?? "", default: ZeekMail()].rows(for: transaction, time)
        case "ftp": return transfers[transaction.uid ?? "", default: ZeekFTP()].rows(for: transaction, time)
        case "ftp-data":
            guard let uid = transaction.bufferText(.ftpControlUID) else { return [] }
            return transfers[uid]?.add(transaction) ?? []
        case "dhcp": return leases.rows(for: transaction, time)
        case "smb": return shares[transaction.uid ?? "", default: ZeekSMB()].rows(for: transaction, time)
        case "sip": return Self.sip(transaction, time)
        case "ntp": return Self.ntp(transaction, time)
        case "radius": return radius(transaction, time)
        case "snmp": return snmp(transaction, time)
        case "ntlm": return [Self.ntlm(transaction, time)]
        case "modbus": return Self.modbus(transaction, time) + modbusDevices.rows(for: transaction, time)
        case "dnp3":
            // A last request over UDP can come after the end of its flow.
            let ended = stations.count < Self.maxStations ? [] : stations.keys.sorted().flatMap { rest(of: $0) }
            return ended + stations[transaction.uid ?? "", default: ZeekDNP3()].rows(for: transaction, time)
        case "rdp": return (Self.rdp(transaction, time).map { [$0] } ?? []) + certificateRows(of: transaction, time)
        case "syslog": return [Self.syslog(transaction, time)]
        case "websocket": return [Self.websocket(transaction, time)]
        case "krb5": return Self.kerberos(transaction, time).map { [$0] } ?? []
        case "ldap": return [Self.ldap(transaction, time)]
        case "mysql": return [Self.mysql(transaction, time)]
        case "pgsql": return [Self.postgresql(transaction, time)]
        case "redis": return Self.redis(transaction, time).map { [$0] } ?? []
        case "mqtt": return Self.mqtt(transaction, time)
        case "rfb": return [Self.rfb(transaction, time)]
        case "irc": return chats[transaction.uid ?? "", default: ZeekIRC()].rows(for: transaction, time)
        case "irc-dcc-data": return chats[transaction.bufferText(.ircControlUID) ?? ""]?.file(transaction) ?? []
        default: return nil
        }
    }

    /// Every certificate is a file, and a new one has a record in `x509`.
    private mutating func certificateRows(of transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let now = time.wallClock.timeIntervalSince1970
        // RDP sends the chain the other way round, and Zeek does not tell its parts apart there.
        let isRDP = transaction.type == "rdp"
        let chain = isRDP ? transaction.certificates.reversed() : transaction.certificates
        let files = chain.enumerated().map { file($1, isHost: isRDP || $0 == 0, of: transaction, time) }
        return files + chain.enumerated().compactMap { index, certificate in
            if let last = certificates[certificate.sha256], now - last < 86_400 { return nil }
            if certificates.count >= Self.maxCertificates { certificates.removeAll() }
            certificates[certificate.sha256] = now
            return Self.x509(certificate, at: now, isHost: isRDP || index == 0)
        }
    }

    private func connection(_ flow: Flow) -> ZeekRow {
        var row = ZeekRow(log: "conn")
        row.setConnection(
            ts: flow.start.timeIntervalSince1970, uid: flow.uid,
            originator: FlowEndpoint(address: flow.originator.address, port: flow.reportedOriginatorPort),
            responder: FlowEndpoint(address: flow.responder.address, port: flow.reportedResponderPort))
        row.set("proto", Self.transport(flow.transport))
        row.set("service", Self.service(flow))
        // A single packet lasts no time, and Zeek then gives no sizes either.
        if flow.originatorPackets + flow.responderPackets > 1 {
            row.set("duration", seconds: flow.duration)
            row.set("orig_bytes", flow.originatorStreamBytes ?? flow.originatorBytes)
            row.set("resp_bytes", flow.responderStreamBytes ?? flow.responderBytes)
        }
        // Zeek follows neither the states nor the history of ICMP and of what it does not know.
        let isSimple = ![.tcp, .udp].contains(flow.transport)
        row.set("conn_state", isSimple ? "OTH" : flow.state.rawValue)
        row.set("local_orig", local.contains(flow.originator.address))
        row.set("local_resp", local.contains(flow.responder.address))
        row.set("missed_bytes", flow.missedBytes ?? 0)
        row.set("history", flow.history.isEmpty || isSimple ? nil : flow.history)
        row.set("orig_pkts", flow.originatorPackets)
        row.set("orig_ip_bytes", flow.originatorDatagramBytes ?? flow.originatorIPBytes)
        row.set("resp_pkts", flow.responderPackets)
        row.set("resp_ip_bytes", flow.responderDatagramBytes ?? flow.responderIPBytes)
        row.set("ip_proto", Int(flow.transport.rawValue))
        return row
    }

    static func transport(_ transport: TransportProtocol) -> String {
        switch transport {
        case .tcp, .udp, .icmp, .icmpv6: zeekName(transport)
        default: "unknown_transport"
        }
    }

    private static func service(_ flow: Flow) -> String? {
        guard !flow.services.isEmpty else { return nil }
        // Zeek does not name the session that carries SMB.
        let names = flow.services.filter { $0 != "netbios" || flow.services.count == 1 }
        let services = withNTLMFirst(names).map { name in
            switch name {
            case "ldap": flow.transport == .udp ? "ldap_udp" : "ldap_tcp"
            case "krb5": flow.transport == .udp ? "krb" : "krb_tcp"
            case "pgsql": "postgresql"
            case "dnp3": flow.transport == .udp ? "dnp3_udp" : "dnp3_tcp"
            case "bittorrent-tracker": "bittorrenttracker"
            default: name
            }
        }
        return services.isEmpty ? nil : services.joined(separator: ",")
    }
}

extension ZeekRow {
    /// The columns that most logs start with.
    mutating func setConnection(ts: Double, uid: String?, originator: FlowEndpoint, responder: FlowEndpoint) {
        set("ts", seconds: ts)
        set("uid", uid)
        setEndpoints(originator: originator, responder: responder)
    }

    mutating func setEndpoints(originator: FlowEndpoint, responder: FlowEndpoint) {
        set("id.orig_h", originator.address.description)
        set("id.orig_p", Int(originator.port))
        set("id.resp_h", responder.address.description)
        set("id.resp_p", Int(responder.port))
    }
}
