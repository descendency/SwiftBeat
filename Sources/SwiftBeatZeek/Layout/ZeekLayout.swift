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
    /// When each certificate was last logged. Zeek logs one again after a day.
    private var certificates: [String: Double] = [:]
    private static let maxCertificates = 100_000

    public init(localNetworks: LocalNetworks = .standard) { local = localNetworks }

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
            return [connection(flow)]
        case .transaction(let transaction, let time): return rows(for: transaction, time)
        case .file(let event): return [file(event)]
        case .weird(let weird): return [Self.weird(weird)]
        default: return nil
        }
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
        case "tls", "dtls": return [Self.ssl(transaction, time)] + newCertificates(of: transaction, time)
        case "ssh": return [ssh(transaction, time)]
        case "quic": return [Self.quic(transaction, time)] + newCertificates(of: transaction, time)
        default: return nil
        }
    }

    private mutating func newCertificates(of transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let now = time.wallClock.timeIntervalSince1970
        return transaction.certificates.enumerated().compactMap { index, certificate in
            if let last = certificates[certificate.sha256], now - last < 86_400 { return nil }
            if certificates.count >= Self.maxCertificates { certificates.removeAll() }
            certificates[certificate.sha256] = now
            return Self.x509(certificate, at: now, isHost: index == 0)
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
        return flow.services.map { name in
            switch name {
            case "ldap": flow.transport == .udp ? "ldap_udp" : "ldap_tcp"
            case "krb5": flow.transport == .udp ? "krb" : "krb_tcp"
            case "pgsql": "postgresql"
            default: name
            }
        }.joined(separator: ",")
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
