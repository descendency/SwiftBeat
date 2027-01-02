import Foundation
import SwiftBeatCore

/// One app-layer transaction, ready for rule matching: its 5-tuple plus
/// the named buffers a rule's sticky-buffer content matches against
/// (`http.uri`, `dns.query`, `tls.sni`, …).
///
/// Phase 9a defines and matches against this; Phase 9b populates it from
/// the live analyzers.
public struct InspectableTransaction: Sendable {
    public let proto: RuleProtocol
    public let transport: String
    public let clientAddress: String
    public let clientPort: UInt16?
    public let serverAddress: String
    public let serverPort: UInt16?
    public let clientIPv4: UInt32?
    public let serverIPv4: UInt32?
    /// Direction of the data that produced this transaction (a request
    /// is client→server). Reserved for `flow` evaluation.
    public let toServer: Bool
    public let buffers: [BufferKind: [UInt8]]
    /// What the server sent, for rules with `flow:to_client`. `nil` if the
    /// transaction describes one direction only.
    public var replyBuffers: [BufferKind: [UInt8]]?

    public init(
        proto: RuleProtocol,
        transport: String,
        clientAddress: String,
        clientPort: UInt16?,
        serverAddress: String,
        serverPort: UInt16?,
        toServer: Bool = true,
        buffers: [BufferKind: [UInt8]]
    ) {
        self.proto = proto
        self.transport = transport
        self.clientAddress = clientAddress
        self.clientPort = clientPort
        self.serverAddress = serverAddress
        self.serverPort = serverPort
        self.clientIPv4 = PacketInspection.parseIPv4(clientAddress)
        self.serverIPv4 = PacketInspection.parseIPv4(serverAddress)
        self.toServer = toServer
        self.buffers = buffers
    }

    func bytes(for kind: BufferKind) -> [UInt8]? { buffers[kind] }
}

extension InspectableTransaction {
    /// Builds an inspectable transaction from an analyzer's event,
    /// mapping its exposed buffers to rule buffer kinds. Returns nil for
    /// events that aren't an app-layer transaction we match on.
    public init?(event: TransactionEvent) {
        guard let proto = RuleProtocol(eventType: event.type) else { return nil }

        var buffers: [BufferKind: [UInt8]] = [:]
        for (field, bytes) in event.inspectionFields {
            if let kind = Self.bufferKind(for: field) {
                buffers[kind] = bytes
            }
        }
        var reply = buffers.filter { Self.isFromServer($0.key) }
        func identify(_ field: TransactionField, in buffers: inout [BufferKind: [UInt8]]) {
            guard let banner = event.inspectionFields[field], let parts = Self.sshParts(banner) else { return }
            (buffers[.sshProto], buffers[.sshSoftware]) = (parts.version, parts.software)
        }
        identify(.sshClientVersion, in: &buffers)
        identify(.sshServerVersion, in: &reply)
        if event.inspectionFields[.smbCommand].map({ $0 == Array("TREE_CONNECT".utf8) }) == true {
            buffers[.smbShare] = event.inspectionFields[.smbShare]
        }

        self.init(
            proto: proto,
            transport: event.transport,
            clientAddress: event.client.address,
            clientPort: event.client.port,
            serverAddress: event.server.address,
            serverPort: event.server.port,
            toServer: true,
            buffers: buffers
        )
        replyBuffers = reply
    }

    /// The same transaction as the server's side of it: the server is the
    /// source of what a rule looks at.
    var reply: InspectableTransaction? {
        replyBuffers.map { buffers in
            InspectableTransaction(
                proto: proto, transport: transport, clientAddress: serverAddress, clientPort: serverPort,
                serverAddress: clientAddress, serverPort: clientPort, toServer: false, buffers: buffers)
        }
    }

    private static func isFromServer(_ kind: BufferKind) -> Bool {
        switch kind {
        case .httpResponseBody, .httpStatus, .dnsQuery, .ja3sHash, .ja4sHash, .certSubject, .certIssuer,
            .certSerial, .certFingerprint, .sshHasshServer:
            true
        default: false
        }
    }

    /// The version and the software in `SSH-2.0-OpenSSH_9.6 comment`.
    private static func sshParts(_ banner: [UInt8]) -> (version: [UInt8], software: [UInt8])? {
        let parts = banner.split(separator: UInt8(ascii: "-"), maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0].elementsEqual("SSH".utf8) else { return nil }
        let end: Set<UInt8> = [0x20, 0x0D, 0x0A]
        return (Array(parts[1]), Array(parts[2].prefix { !end.contains($0) }))
    }

    /// Maps an analyzer field to its rule buffer; nil for fields that
    /// exist for logging/policy only (e.g. the negotiated TLS version).
    static func bufferKind(for field: TransactionField) -> BufferKind? {
        switch field {
        case .httpUri: .httpUri
        case .httpMethod: .httpMethod
        case .httpHost: .httpHost
        case .httpUserAgent: .httpUserAgent
        case .httpHeader: .httpHeader
        case .httpRequestBody: .httpRequestBody
        case .httpResponseBody: .httpResponseBody
        case .httpStatus: .httpStatus
        case .httpCookie: .httpCookie
        case .dnsQuery: .dnsQuery
        case .tlsSni: .tlsSni
        case .tlsJa4: .ja4Hash
        case .tlsJa4s: .ja4sHash
        case .tlsJa3: .ja3Hash
        case .tlsJa3s: .ja3sHash
        case .tlsCertSubject: .certSubject
        case .tlsCertIssuer: .certIssuer
        case .tlsCertSerial: .certSerial
        case .tlsCertFingerprint: .certFingerprint
        case .sshHassh: .sshHassh
        case .sshHasshServer: .sshHasshServer
        default: nil
        }
    }
}
