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
        let proto: RuleProtocol
        switch event.type {
        case "http": proto = .http
        case "dns": proto = .dns
        case "tls": proto = .tls
        default: return nil
        }

        var buffers: [BufferKind: [UInt8]] = [:]
        for (field, bytes) in event.inspectionFields {
            if let kind = Self.bufferKind(for: field) {
                buffers[kind] = bytes
            }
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
        case .tlsJa3: .ja3Hash
        case .tlsJa3s: .ja3sHash
        case .tlsCertSubject: .certSubject
        case .tlsCertIssuer: .certIssuer
        case .tlsCertSerial: .certSerial
        case .tlsCertFingerprint: .certFingerprint
        case .tlsVersion, .tlsCipher, .tlsAlpn: nil
        // SSH fields are log/policy-only for now.
        case .sshClientVersion, .sshServerVersion, .sshHassh, .sshHasshServer: nil
        }
    }
}
