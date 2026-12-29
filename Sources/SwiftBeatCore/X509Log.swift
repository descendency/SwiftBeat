import SwiftFlowCore

public typealias CertificateInfo = SwiftFlowCore.CertificateInfo

extension CertificateInfo {
    /// Whether the certificate had expired at `ts` (or wasn't yet valid).
    public func isExpired(at ts: Double) -> Bool {
        ts < notBeforeSeconds || ts > notAfterSeconds
    }
}
