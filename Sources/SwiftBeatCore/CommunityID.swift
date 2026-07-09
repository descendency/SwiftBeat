import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

#if canImport(Glibc)
    import Glibc
#else
    import Darwin
#endif

/// Computes the Community ID flow hash (v1) — a deterministic
/// 5-tuple fingerprint that Zeek, Suricata, and other tools all produce
/// identically, so a flow can be correlated across them. The two
/// endpoints are ordered canonically, so both directions hash the same.
///
/// Format: `1:` + base64(SHA1(seed ‖ addrs ‖ proto ‖ 0 ‖ ports)).
public enum CommunityID {
    /// Returns the Community ID for a flow, or nil when an address can't
    /// be parsed. `proto` is the IP protocol number (6 TCP, 17 UDP, …).
    public static func compute(
        proto: UInt8,
        sourceAddress: String, sourcePort: UInt16,
        destinationAddress: String, destinationPort: UInt16,
        seed: UInt16 = 0
    ) -> String? {
        guard let sAddr = addressBytes(sourceAddress),
              let dAddr = addressBytes(destinationAddress),
              sAddr.count == dAddr.count
        else { return nil }

        // Order endpoints so both directions collapse to one id.
        let ordered: (a: [UInt8], ap: UInt16, b: [UInt8], bp: UInt16)
        if isLess(sAddr, sourcePort, dAddr, destinationPort) {
            ordered = (sAddr, sourcePort, dAddr, destinationPort)
        } else {
            ordered = (dAddr, destinationPort, sAddr, sourcePort)
        }

        var material: [UInt8] = []
        material.append(UInt8(seed >> 8)); material.append(UInt8(seed & 0xFF))
        material.append(contentsOf: ordered.a)
        material.append(contentsOf: ordered.b)
        material.append(proto)
        material.append(0)  // padding byte
        material.append(UInt8(ordered.ap >> 8)); material.append(UInt8(ordered.ap & 0xFF))
        material.append(UInt8(ordered.bp >> 8)); material.append(UInt8(ordered.bp & 0xFF))

        let digest = Insecure.SHA1.hash(data: Data(material))
        return "1:" + Data(digest).base64EncodedString()
    }

    /// The proto number for a transport label used in `conn.log`.
    public static func protocolNumber(for transport: String) -> UInt8? {
        switch transport.lowercased() {
        case "tcp": 6
        case "udp": 17
        case "icmp": 1
        default: nil
        }
    }

    private static func isLess(_ a: [UInt8], _ ap: UInt16, _ b: [UInt8], _ bp: UInt16) -> Bool {
        for (x, y) in zip(a, b) where x != y { return x < y }
        return ap < bp
    }

    /// Parses an IPv4 or IPv6 address string into its network-order
    /// bytes via `inet_pton`.
    private static func addressBytes(_ text: String) -> [UInt8]? {
        var v4 = in_addr()
        if text.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return withUnsafeBytes(of: &v4.s_addr) { Array($0) }
        }
        var v6 = in6_addr()
        if text.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) }
        }
        return nil
    }
}
