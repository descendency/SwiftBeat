import Foundation
import SwiftBeatEVE
import SwiftFlowCore

/// The detector supplies the verdict and classification. The renderer owns the envelope.
public struct EveAlert: Encodable, Sendable {
    private let record: EveRecord

    public init(from alert: Alert, classifications: ClassificationConfig = .init()) {
        let entry = alert.classtype.flatMap { classifications[$0] }
        let signature = SwiftBeatEVE.EveAlert(
            action: ["drop", "reject"].contains(alert.action) ? "blocked" : "allowed",
            signatureID: alert.sid, rev: alert.rev, signature: alert.message,
            category: entry?.description ?? alert.classtype,
            severity: alert.priority ?? entry?.priority ?? 3)
        let proto = alert.transport ?? alert.proto
        let app = alert.transport == nil ? nil : alert.proto
        let date = alert.timestampSeconds.map(Date.init(timeIntervalSince1970:))
        if let date, let src = IPAddress(alert.sourceAddress), let dst = IPAddress(alert.destinationAddress),
           proto == "tcp" || proto == "udp" {
            record = EveRecord(alert: signature,
                source: FlowEndpoint(address: src, port: alert.sourcePort ?? 0),
                destination: FlowEndpoint(address: dst, port: alert.destinationPort ?? 0),
                transport: proto == "tcp" ? .tcp : .udp, appProto: app, at: date)
        } else {
            record = EveRecord(alert: signature, date: date, sourceIP: alert.sourceAddress,
                sourcePort: alert.sourcePort, destinationIP: alert.destinationAddress,
                destinationPort: alert.destinationPort, proto: proto, appProto: app, communityID: nil)
        }
    }

    public func encode(to encoder: Encoder) throws { try record.encode(to: encoder) }
}
