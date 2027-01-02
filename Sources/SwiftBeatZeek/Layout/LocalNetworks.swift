import SwiftFlowCore

/// The networks that Zeek calls local. `local_orig` and `local_resp` tell who
/// belongs to them.
public struct LocalNetworks: Sendable, Equatable {
    private struct Network: Equatable {
        /// The first and the last 8 bytes, in which an IPv4 address fills only the first 4.
        let high, low, highMask, lowMask: UInt64
        let isIPv4: Bool

        init(_ bytes: [UInt8], length: Int) {
            (high, low) = Network.halves(bytes)
            isIPv4 = bytes.count == 4
            highMask = length >= 64 ? .max : ~(UInt64.max >> UInt64(length))
            lowMask = length <= 64 ? 0 : length >= 128 ? .max : ~(UInt64.max >> UInt64(length - 64))
        }

        static func halves(_ bytes: [UInt8]) -> (UInt64, UInt64) {
            var halves: (UInt64, UInt64) = (0, 0)
            for (index, byte) in bytes.enumerated() {
                let shift = UInt64(56 - index % 8 * 8)
                if index < 8 { halves.0 |= UInt64(byte) << shift } else { halves.1 |= UInt64(byte) << shift }
            }
            return halves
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
            networks.append(Network(bytes, length: length))
        }
    }

    /// What Zeek counts as private unless told otherwise: what cannot be reached
    /// over the Internet, also as 6to4 addresses.
    public static let standard = LocalNetworks([
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
        "203.0.113.0/24", "224.0.0.0/24", "239.0.0.0/8", "240.0.0.0/4", "255.255.255.255/32",
        "2002::/24", "2002:a00::/24", "2002:6440::/26", "2002:7f00::/24", "2002:a9fe::/32", "2002:ac10::/28",
        "2002:c000::/40", "2002:c000:200::/40", "2002:c0a8::/32", "2002:c612::/31", "2002:c633:6400::/40",
        "2002:cb00:7100::/40", "2002:e000::/40", "2002:ef00::/24", "2002:f000::/20", "2002:ffff:ffff::/48",
        "::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:2::/48", "2001:db8::/32",
        "fc00::/7", "fe80::/10", "fec0::/10",
    ])!

    public func adding(_ others: LocalNetworks) -> LocalNetworks {
        var sum = self
        sum.networks += others.networks
        return sum
    }

    public func contains(_ address: IPAddress) -> Bool {
        let bytes = address.bytes
        let (high, low) = Network.halves(bytes)
        return networks.contains {
            $0.isIPv4 == (bytes.count == 4) && (high ^ $0.high) & $0.highMask == 0 && (low ^ $0.low) & $0.lowMask == 0
        }
    }
}
