# Reporting ownership and migration

SwiftPacket supplies wire data. SwiftFlow turns that data into conversations,
transactions, file transfers and anomalies. SwiftBeat maps those observations
and its own decisions to Zeek and Suricata records.

## Library consumers

Add the SwiftBeat package and select only the products you need. Both
renderers depend directly on SwiftFlowCore 0.16.x. They work without
SwiftBeatDetect, the CLI, or libpcap. Use the same SwiftFlow version for
your event producer and your renderer.

| Previous import | Replacement | Entry point |
| --- | --- | --- |
| SwiftFlowZeek | SwiftBeatZeek | ZeekEventRenderer.lines(for:) |
| SwiftFlowEVE | SwiftBeatEVE | EveEventRenderer.jsonLines(for:) |
| SwiftBeatCore capture helpers | SwiftBeatCapture | openFileSource, openLiveSource, defragmented, availableInterfaces |
| SwiftBeatCore protocol records | SwiftBeatZeek | Initialize with a Transaction and CaptureTime |
| SwiftBeatCore.EveEventRecord | SwiftBeatEVE.EveRecord | Use a native transaction, flow or file event |

Use one renderer per format. Passing the original file event to both
renderers emits one record per transfer. The transaction also carries
those files for inspection. Rendering them a second time duplicates output.

```swift
import Foundation
import SwiftFlowCore
import SwiftBeatZeek
import SwiftBeatEVE

func report(_ event: FlowEvent) throws {
    for row in ZeekEventRenderer().lines(for: event) {
        print(row.log, row.line)
    }
    for line in try EveEventRenderer().jsonLines(for: event) {
        print(line)
    }
}
```

For Zeek JSON lines, use `try ZeekEventRenderer().jsonLines(for: event, encoder: JSONEncoder())`.
The CLI uses these same record builders. Applications that used
`bus.subscribe { logs.handle($0) }` should pass `logs: logs` directly to
`AnalysisEngine.run`. An optional `bus:` still delivers policy and detection
events alongside the logs.

## Output changes

- Zeek transactions use their start time. DNS TTLs have six decimal places.
  TSV distinguishes unset, empty, and literal marker values. Control characters,
  backslashes and vector separators are escaped.
- files.log adds is_orig after source. Uploads and downloads have separate
  rows. HTTP transactions can generate two file_hash policy events.
- pe.log has the headers of each Windows program in files.log, with the same `fuid`: machine, compile time,
  oldest Windows, protections, tables and sections. A program with a missing part has what comes before it.
  Programs inside archives and compressed HTTP bodies are not read.
- ocsp.log has a line for each certificate that somebody asked about, by HTTP or stapled to a TLS or QUIC
  handshake (`method` is then `stapled`). `status` says if the server answered, and `cert_status` what. Answers of
  TLS 1.3 and QUIC need `--key-log`, and those of DTLS are not read.
- QUIC has its own log. DTLS uses the SSL and X.509 logs.
- smtp, imap, pop3, ftp, smb, kerberos, ldap, mysql, postgresql and redis have
  a log with one line for each command: the shared columns, then `duration`,
  `request`, `response`, `outcome` and the fields of the protocol. Only
  `--layout zeek` gives them the columns of Zeek. EVE has no records for them.
- sip, dhcp, ntp, syslog, coap, modbus, dnp3, rdp, rdpeudp, bgp, tacacs, radius, snmp and ntlm have logs with the same layout.
  The requester is the originator, so it can be the server of the connection. DHCP keeps
  the addresses of the request, which for a broadcast are 0.0.0.0 and 255.255.255.255.
  In dnp3 the master station is always the originator. What a device reports by itself has the request
  `UNSOLICITED_RESPONSE`.
  TACACS+ shows users and commands only with `--tacacs-secret-file`. A syslog message is
  copied as it is, with any password in it. ntlm has the logins inside SMB, HTTP and LDAP, whose own logs stay
  as they are. In snmp, `community` is `<hidden>` unless it is `public` or `private`, because most devices take
  it as a password.
- rdp has one line for each connection to a remote desktop. `security` is what the server picked. After
  TLS or CredSSP the connection is in ssl.log too, and rdp.log shows the client and the user only with
  `--key-log`. rdpeudp has the handshakes of RDP over UDP. The certificates of RDP's own encryption are in
  x509.log.
- telnet, rlogin and rsh have the same layout, with one line for each login. `request` is `LOGIN` with the name, and
  `response` is `accepted` or `refused`. Telnet has no answer for that, so common texts of servers decide: a
  shell prompt, "Last login" or a new question. A connection without a login is one `SESSION`. The
  `request` of rsh is the command. What is typed after a login is not read.
- portmapper, mount, nfs and rpc have the same layout, with one line for each call of ONC RPC over TCP or UDP, on any port.
  `user` and `host` are what the client says about itself. `path` is a name as in the call. For calls that
  have only a handle of a file, it is the name under which the same connection found the file before.
  NFS 4 has one line for each list of operations. rpc.log has the other programs, without their arguments.
- The names of NetBIOS (UDP 137) are in dns.log, with the last byte of the name, such as `FILES<20>`. netbios.log has one
  line for each datagram on UDP 138, whose details tell what Windows announces, and for each session on TCP 139.
- ident.log and finger.log have one line for each question about a user, and ncp.log one for each request to a NetWare server.
- bittorrent.log has the handshakes of peers on any port and the messages of the distributed hash table, and
  bittorrent_tracker.log what clients tell a tracker over HTTP, which http.log has as well. Encrypted peers and uTP are
  not recognized. gnutella.log has one line for each connection and search that is not compressed.
- `details` is the last column of conn, http, dns, ssl, ssh, quic and the logs of commands. It
  is an object in JSON, and a list of `name=value` in TSV. files.log ends with `filename` and
  `missing_bytes`: how much of a file was not seen. Its hashes can then be unset.
- mqtt, rfb, irc, xmpp and irc_dcc_data have that layout too, with the client of the connection as the
  originator. The detail `from=server` tells that the other side asked or spoke. rfb has one line for a session,
  and the files that IRC clients send to each other are in irc_dcc_data. Passwords, the keys of channels, and
  the text of messages are left out.
- websocket and ftp_data have the same layout as the logs of commands. With `--key-log`, so do
  ssh_auth, ssh_channel, ssh_forward and sftp, and the other logs include what is inside
  encrypted connections. HTTP/3 requests are in http.log.
- netflow.log has the flows that routers report with NetFlow or IPFIX. sflow.log has the same columns
  for each packet that a switch sampled with sFlow: `sampling` is the rate, `orig_ip_bytes` the length of the
  packet, and `start` and `end` are unset. sflow_counters.log has the counters of interfaces. Zeek has no such logs.
- `logs --layout zeek` has Zeek's columns, values and file headers for conn, http, dns, ssl, x509, ssh,
  quic, files, pe, ocsp, weird, smtp, ftp, dhcp, sip, kerberos, ldap, ldap_search, smb_files, smb_mapping, smb_cmd, mysql,
  postgresql, redis, ntp, ntp_control, ntp_private, modbus, known_modbus, modbus_register_change, dnp3, rdp, radius, snmp, ntlm, syslog, websocket,
  mqtt_connect, mqtt_publish, mqtt_subscribe, rfb and irc, and so does notice.log with
  `notice --layout zeek`. They differ from Zeek in these points:
  - `tunnel_parents` of conn is always unset.
  - `response_body_len` and the files of http count compressed bytes, which Zeek unpacks first. The
    parts of a multipart body are one file. A password in `Authorization` is always `<hidden>`.
  - `curve` and `ssl_history` of ssl are unset for DTLS, and so is `client_cert_chain_fps` if the
    client sent a certificate. x509 has no certificates of clients.
  - `auth_success` and `auth_attempts` of ssh are unset. Zeek guesses them from packet sizes.
  - `history` of quic is unset.
  - In files, `timedout` is always false and `depth` 0. Each answer to a request for a range is its own file.
  - ocsp has answers only, as in Zeek. An answer larger than 32 KB is not read.
  - weird has SwiftBeat's anomalies, which are fewer than Zeek's: checksums, packets that cannot be
    decoded, gaps, and odd framing of HTTP.
  - In notice, the place of the address is unset, and the only action is `Notice::ACTION_LOG`. Notices
    are the same if their name, text and addresses are.
  - smtp has no headers if only the server's side was captured.
  - kerberos has no columns for certificates, and no tickets inside SMB, LDAP or RPC.
  - ldap and ldap_search have no LDAP over UDP. Filters can have other parentheses.
  - smb_cmd fills `tree` where Zeek leaves it empty. SMB 1 is not read.
  - postgresql has a line for each step of an extended query, and no notices of the server.
  - rdp has the names of about 90 common keyboards, and `keyboard-NUMBER` for others. With `--key-log`
    it has what is inside TLS, and then `result` is that of the server and not `encrypted`.
  - redis shows how many values an array has, not the values.
  - syslog has no messages without a priority.
  - snmp has the community as it is, as in Zeek. Traffic on any port counts, and there is no SNMP over TCP.
  - radius also has the ports 1645 and 1646. Accounting is only in SwiftBeat's own layout.
  - ntlm has a line for each login, and Zeek only one for the first of a connection. It also has those of
    HTTP, which Zeek does not read, and none of SMB 1, mail or RPC. `service` of conn names NTLM only with SMB and LDAP,
    and never `gssapi`.
  - known_modbus and modbus_register_change are always written. Zeek needs two policy scripts for them.
    As in Zeek, a register belongs to the address of a device, so the units behind a gateway share their registers.
    Registers of at most 10,000 devices, and 500,000 in all, are remembered.
  - mqtt_publish says `ok` however late the acknowledgment comes; Zeek gives up after 5 seconds. In MQTT 5,
    which Zeek does not read, the payload has no properties. mqtt_connect has the payload of a will as it is, with
    any secret in it, and so has mqtt_publish.
  - rfb is written at the refusal of a session, and not at the end of the connection.
  - irc has the keys of channels as `<hidden>`. The line of a file is written when it has arrived.
  - Messages that were sent again after the answer are not in sip, dhcp and postgresql.
- `logs --extract-dir` saves files as `PROTOCOL-fuid`. Nobody else can read them. They can be malware, so open them
  with care. `extracted_cutoff` in Zeek's layout says if a limit cut one short.
- EVE timestamps use UTC. Unanswered DNS requests are queries. Flow records
  include app_proto when available. Detection alerts include gid and separate
  transport from application protocol for transaction matches.
- TransactionEvent remains the existing NDJSON and Elasticsearch document.
  Its inspection fields and files are available in memory. Use files for
  complete coverage. The legacy file property prefers the response.

## Maintaining coverage

When adding a SwiftFlow analyzer, test the neutral event first. In SwiftBeat,
record the intended Zeek and EVE mappings or document why the event is
inspection-only. Test the typed record, column count, JSON keys and CLI
delivery against a capture. A new analyzer does not automatically get a log.

## Compatible releases

| SwiftBeat | SwiftFlow | SwiftPacket | Renderer imports |
| --- | --- | --- | --- |
| 0.37.x | 0.10.x | 0.6.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.38.x | 0.12.x | 0.7.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.39.x | 0.13.x | 0.7.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.40.x | 0.15.x | 0.7.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.41.x | 0.16.x | 0.7.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.42.x | 0.17.x | 0.10.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.43.x | 0.18.x | 0.10.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.44.x | 0.19.x | 0.11.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.45.x | 0.20.x | 0.11.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.46.x | 0.21.x | 0.11.x | SwiftBeatZeek, SwiftBeatEVE |
| 0.47.x | 0.22.x | 0.12.x | SwiftBeatZeek, SwiftBeatEVE |

SwiftFlow 0.11.x deprecated its own renderer products. If you use those
products, update the package requirements and imports together. Applications
that only consume native events can depend on SwiftFlowCore alone.
