import Foundation

/// Resolves rule variables (`$HOME_NET`, `$HTTP_PORTS`, …) to address
/// and port specs, mirroring Suricata's `vars` section.
///
/// Unknown variables resolve to `any` rather than failing, so a rule
/// referencing a variable this table doesn't define still matches
/// permissively instead of silently never firing.
public struct VariableTable: Sendable {
    public var addresses: [String: AddressSpec]
    public var ports: [String: PortSpec]

    public init(addresses: [String: AddressSpec] = [:], ports: [String: PortSpec] = [:]) {
        self.addresses = addresses
        self.ports = ports
    }

    /// Looks up an address variable by its rule token (`$HOME_NET`),
    /// returning `.any` when undefined.
    public func address(for token: String) -> AddressSpec {
        addresses[Self.strip(token)] ?? .any
    }

    /// Looks up a port variable by its rule token (`$HTTP_PORTS`),
    /// returning `.any` when undefined.
    public func port(for token: String) -> PortSpec {
        ports[Self.strip(token)] ?? .any
    }

    private static func strip(_ token: String) -> String {
        token.hasPrefix("$") ? String(token.dropFirst()) : token
    }

    /// Defaults: HOME_NET is RFC1918 private space, EXTERNAL_NET is
    /// everything, and HTTP_PORTS covers the usual cleartext ports.
    public static let standard: VariableTable = {
        let home = AddressSpec.list([
            .ipv4(IPv4Network("10.0.0.0/8")!),
            .ipv4(IPv4Network("172.16.0.0/12")!),
            .ipv4(IPv4Network("192.168.0.0/16")!),
        ])
        return VariableTable(
            addresses: [
                "HOME_NET": home,
                "EXTERNAL_NET": .any,
                "HTTP_SERVERS": home,
                "DNS_SERVERS": home,
                "SMTP_SERVERS": home,
            ],
            ports: [
                "HTTP_PORTS": .list([.single(80), .single(8080), .single(8000)]),
                "SHELLCODE_PORTS": .any,
                "ORACLE_PORTS": .any,
                "SSH_PORTS": .single(22),
                "DNS_PORTS": .single(53),
            ]
        )
    }()
}
