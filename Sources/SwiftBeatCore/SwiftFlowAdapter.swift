import Foundation
import SwiftFlow

// ─────────────────────────────────────────────────────────────────────
// SwiftFlow adapter — the single seam that translates SwiftFlow's neutral
// event/value types into SwiftBeat's, so the detection engine, policy
// layer, log renderers, and CLI keep consuming `NetworkEvent`/
// `TransactionEvent`/`ConnectionRecord` unchanged while the stateful
// engine underneath is SwiftFlow's decode-once `FlowEngine`.
//
// SwiftFlow's types are deliberately parallel to SwiftBeat's (same field
// names, same `TransactionField` raw values), so every map below is a
// mechanical, total translation.
// ─────────────────────────────────────────────────────────────────────

extension NetworkEvent {
    /// Adapts one SwiftFlow event to SwiftBeat's bus event. Returns nil
    /// for `.file`: SwiftBeat carries the file on its transaction (via
    /// `TransactionEvent.file`), so the standalone file event is
    /// redundant here.
    init?(flowEvent: SwiftFlow.FlowEvent) {
        switch flowEvent {
        case .packet(let summary):
            self = .packet(PacketInspection(summary: summary))
        case .flow(let flow):
            self = .connection(ConnectionRecord(flow: flow))
        case .transaction(let transaction, let time):
            self = .transaction(TransactionEvent(transaction: transaction), time.wallClock)
        case .weird(let weird):
            self = .weird(WeirdRecord(weird: weird))
        case .file:
            // The file already rides on its transaction (`.file`).
            return nil
        case .activeFlows, .stream:
            // Periodic active-flow snapshots and raw reassembled-stream
            // bytes aren't part of SwiftBeat's connection-correlated bus;
            // the `flows`/`tcp` commands consume those events directly.
            return nil
        }
    }
}

// MARK: - Endpoint / transport helpers

extension Endpoint {
    init(_ endpoint: SwiftFlow.FlowEndpoint) {
        self.init(address: endpoint.address.description, port: endpoint.port)
    }
}

extension PacketInspection.Transport {
    init(_ proto: SwiftFlow.TransportProtocol) {
        switch proto {
        case .tcp: self = .tcp
        case .udp: self = .udp
        default: self = proto.isICMP ? .icmp : .other(proto.rawValue)
        }
    }
}

extension TCPFlags {
    /// SwiftFlow's `TCPFlagSet` shares SwiftBeat's low-byte bit layout
    /// (FIN=0 … CWR=7), so the raw byte carries straight across.
    init(_ flags: SwiftFlow.TCPFlagSet) {
        self.init(rawValue: UInt8(truncatingIfNeeded: flags.rawValue))
    }
}

// MARK: - Packet

extension PacketInspection {
    init(summary: SwiftFlow.PacketSummary) {
        let sourceAddress = summary.source.address.description
        let destinationAddress = summary.destination.address.description
        let isIPv6 = summary.source.address.isIPv6
        self.init(
            sourceAddress: sourceAddress,
            destinationAddress: destinationAddress,
            sourceIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(sourceAddress),
            destinationIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(destinationAddress),
            isIPv6: isIPv6,
            transport: PacketInspection.Transport(summary.transport),
            sourcePort: summary.source.port == 0 ? nil : summary.source.port,
            destinationPort: summary.destination.port == 0 ? nil : summary.destination.port,
            payload: summary.payload,
            timestamp: summary.time.wallClock,
            byteCount: summary.byteCount,
            icmpType: summary.icmpType,
            icmpCode: summary.icmpCode,
            ipTTL: summary.ttl,
            tcpFlags: summary.tcpFlags.map(TCPFlags.init)
        )
    }
}

// MARK: - Connection / flow

extension ConnectionRecord {
    init(flow: SwiftFlow.Flow) {
        self.init(
            ts: flow.start.timeIntervalSince1970,
            uid: flow.uid,
            originatorAddress: flow.originator.address.description,
            originatorPort: flow.reportedOriginatorPort,
            responderAddress: flow.responder.address.description,
            responderPort: flow.reportedResponderPort,
            proto: flow.transport.name,
            service: flow.service,
            duration: flow.duration,
            originatorBytes: flow.originatorBytes,
            responderBytes: flow.responderBytes,
            connectionState: flow.state.rawValue,
            history: flow.history,
            originatorPackets: flow.originatorPackets,
            originatorIPBytes: flow.originatorIPBytes,
            responderPackets: flow.responderPackets,
            responderIPBytes: flow.responderIPBytes,
            communityID: flow.communityID
        )
    }
}

// MARK: - Transaction

extension TransactionEvent {
    init(transaction tx: SwiftFlow.Transaction) {
        var inspectionFields: [TransactionField: [UInt8]] = [:]
        for (field, bytes) in tx.buffers {
            if let mapped = TransactionField(rawValue: field.rawValue) {
                inspectionFields[mapped] = bytes
            }
        }
        self.init(
            type: tx.type,
            transport: tx.transport.name,
            client: Endpoint(tx.client),
            server: Endpoint(tx.server),
            startSeconds: tx.start.secondsDouble,
            durationMilliseconds: tx.latency.map { $0.secondsDouble * 1000 },
            status: TransactionEvent.Status(rawValue: tx.status.rawValue) ?? .ok,
            query: tx.query,
            response: tx.response,
            bytesOut: tx.bytesOut,
            bytesIn: tx.bytesIn,
            uid: tx.uid,
            inspectionFields: inspectionFields
        )
        self.communityID = tx.communityID
        self.certificates = tx.certificates.map(CertificateInfo.init)
        self.dnsAnswers = tx.dnsAnswers.map(DNSAnswerInfo.init)
        // SwiftBeat carries a single file per transaction (the response
        // body); prefer a server→client file, else the first.
        self.file = (tx.files.first { !$0.fromClient } ?? tx.files.first).map(FileInfo.init)
    }
}

extension CertificateInfo {
    init(_ c: SwiftFlow.CertificateInfo) {
        self.init(
            subject: c.subject, issuer: c.issuer, serial: c.serial, version: c.version,
            notBeforeSeconds: c.notBeforeSeconds, notAfterSeconds: c.notAfterSeconds,
            keyAlgorithm: c.keyAlgorithm, signatureAlgorithm: c.signatureAlgorithm,
            keyBits: c.keyBits, sanDNS: c.sanDNS, sha1: c.sha1, sha256: c.sha256,
            isCA: c.isCA, isSelfIssued: c.isSelfIssued
        )
    }
}

extension DNSAnswerInfo {
    init(_ a: SwiftFlow.DNSAnswer) {
        self.init(name: a.name, typeName: a.typeName, rdata: a.rdata, ttl: a.ttl)
    }
}

extension FileInfo {
    init(_ f: SwiftFlow.FileObject) {
        self.init(
            fuid: f.fuid, source: f.source, mimeType: f.mimeType,
            totalBytes: f.totalBytes, md5: f.md5, sha256: f.sha256
        )
    }
}

// MARK: - Weird

extension WeirdRecord {
    init(weird: SwiftFlow.Weird) {
        self.init(
            ts: weird.timestamp.timeIntervalSince1970,
            name: weird.name,
            addl: weird.detail,
            uid: weird.uid,
            originatorAddress: weird.source.map { $0.address.description },
            originatorPort: weird.source.flatMap { $0.port == 0 ? nil : $0.port },
            responderAddress: weird.destination.map { $0.address.description },
            responderPort: weird.destination.flatMap { $0.port == 0 ? nil : $0.port }
        )
    }
}
