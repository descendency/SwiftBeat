import SwiftFlowCore

/// The networks that Zeek calls local. `local_orig` and `local_resp` tell who
/// belongs to them.
public struct LocalNetworks: Sendable, Equatable {
    private struct Network: Equatable {
        let bytes: [UInt8]
        let length: Int

        func contains(_ address: [UInt8]) -> Bool {
            guard address.count == bytes.count else { return false }
            let whole = length / 8
            guard address[..<whole] == bytes[..<whole] else { return false }
            let rest = length % 8
            return rest == 0 || (address[whole] ^ bytes[whole]) >> UInt8(8 - rest) == 0
        }
    }

    private var networks: [Network] = []

    /// Networks such as `10.0.0.0/8`, `2001:db8::/32`, or a single address.
    /// `nil` if one of them cannot be read.
    public init?(_ texts: [String]) {
        for text in texts {
            let parts = text.split(separator: "/", omittingEmptySubsequences: false)
            guard parts.count <= 2, let address = IPAddress(String(parts[0])) else { return nil }
            let bytes = address.bytes
            guard let length = parts.count == 2 ? Int(parts[1]) : bytes.count * 8,
                (0...bytes.count * 8).contains(length)
            else { return nil }
            networks.append(Network(bytes: bytes, length: length))
        }
    }

    /// What Zeek counts as private unless told otherwise.
    public static let standard = LocalNetworks([
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
        "fc00::/7", "fe80::/10", "::1/128",
    ])!

    public func adding(_ others: LocalNetworks) -> LocalNetworks {
        var sum = self
        sum.networks += others.networks
        return sum
    }

    public func contains(_ address: IPAddress) -> Bool {
        let bytes = address.bytes
        return networks.contains { $0.contains(bytes) }
    }
}
