import ArgumentParser
import Foundation
import SwiftBeatCore

/// Files with secrets, which open encrypted connections.
struct SecretOptions: ParsableArguments {
    @Option(
        name: .customLong("key-log"),
        help: ArgumentHelp(
            "File with the keys of connections, to read what is inside them.",
            discussion: """
                The lines of SSLKEYLOGFILE for TLS, DTLS and QUIC, <cookie> SHARED_SECRET <secret>
                for SSH, SMB_SESSION <session ID> <key> for SMB, KERBEROS_KEY <encryption type> <key>
                and NTLM_HASH <password hash> for LDAP that a login seals, and TACACS_SECRET <text>.
                The file is read once at the start.
                """))
    var keyLog: String?

    @Option(
        name: .customLong("keytab"),
        help: "Kerberos keytab file with the keys of LDAP servers, to read what logins to them seal.")
    var keytab: String?

    @Option(
        name: .customLong("tacacs-secret-file"),
        help: "File with the secret of the TACACS+ server, to show users and commands in tacacs.log.")
    var tacacsSecretFile: String?

    func read() throws -> SessionSecrets {
        var secrets = SessionSecrets()
        if let keyLog {
            secrets = SessionSecrets.parse(String(decoding: try Data(contentsOf: URL(fileURLWithPath: keyLog)), as: UTF8.self))
            guard
                secrets.tls != nil || secrets.ssh != nil || !secrets.smb.isEmpty || secrets.tacacs != nil
                    || !secrets.kerberos.isEmpty || !secrets.ntlm.isEmpty
            else {
                throw ValidationError("\(keyLog) has no keys.")
            }
        }
        if let keytab {
            guard secrets.add(keytab: try Data(contentsOf: URL(fileURLWithPath: keytab))) else {
                throw ValidationError("\(keytab) has no Kerberos keys.")
            }
        }
        if let path = tacacsSecretFile {
            // The first line of the file.
            let secret = try Data(contentsOf: URL(fileURLWithPath: path)).prefix { $0 != 0x0A && $0 != 0x0D }
            guard !secret.isEmpty else { throw ValidationError("\(path) has no secret in its first line.") }
            secrets.tacacs = String(decoding: secret, as: UTF8.self)
        }
        return secrets
    }
}
