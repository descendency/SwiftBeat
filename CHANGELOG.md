# Changelog

All notable changes to this project are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.47.0] - 2027-01-02

### Added
- `logs` writes `telnet.log`, `rlogin.log` and `rsh.log` with the logins of remote shells, and `portmapper.log`,
  `mount.log`, `nfs.log` and `rpc.log` with the calls of ONC RPC over TCP and UDP. Each has a policy
  event, and rules can name these protocols.
- `dns.log` has the names of NetBIOS (UDP 137). `logs` writes `netbios.log` for its datagrams and sessions, `ident.log`,
  `finger.log`, `gnutella.log`, `ncp.log`, `bittorrent.log` for peers and the distributed hash table, and
  `bittorrent_tracker.log` for trackers over HTTP. Each has a policy event, and rules can name these protocols.
- Remote desktops: `rdp.log` with the cookie, the protection that the server picks or why it refuses, the
  client and the encryption, in both layouts, and `rdpeudp.log` for RDP over UDP. Connections that
  switch to TLS or CredSSP are in `ssl.log` and `x509.log` as well, and with `--key-log` `rdp.log` has the
  client and the user inside. The policy events are `rdp_request` and `rdpeudp_request`, and
  `login_attempt` if the secrets show the login. Rules can name `rdp`.
- MQTT, RFB (VNC), IRC and XMPP: `mqtt.log`, `rfb.log`, `irc.log` and `xmpp.log`, events for policies, and rules with these
  protocols. `irc_dcc_data.log` has the files that IRC clients send to each other.
- `--layout zeek` writes `mqtt_connect`, `mqtt_publish`, `mqtt_subscribe`, `rfb` and `irc` as Zeek does.
- `pe.log`: the headers of Windows programs in files of every protocol, with machine, compile time,
  protections, tables and sections. The policy event is `file_pe`.
- `ocsp.log`: questions whether certificates were revoked and their answers, over HTTP or stapled to a TLS or
  QUIC handshake. The policy event is `ocsp_status`.
- `logs --layout zeek` writes `pe.log` and `ocsp.log` with Zeek's columns, and lists stapled answers in `files.log`.
- `dnp3.log` for DNP3 over TCP and UDP, which control centers of power and water networks speak, with
  the objects, indications, commands and files of each request in `details`. Policies get `dnp3_request`, and rules
  can name `dnp3`. With `--layout zeek` the log has Zeek's columns.
- `known_modbus.log` and `modbus_register_change.log` with `--layout zeek`: the hosts that speak
  Modbus, and the holding registers whose values changed between two reads.
- `radius.log`, `snmp.log` and `ntlm.log`, with Zeek's columns in Zeek's layout. `ntlm.log` has the
  logins inside SMB, HTTP and LDAP. SwiftBeat's own layout hides an SNMP community unless it is
  `public` or `private`. Zeek's layout shows it, as Zeek does.
- Policy events `radius_request`, `snmp_request` and `ntlm_request`, and rules for the protocols `radius`, `snmp` and `ntlm`.
- `login_attempt` covers Telnet, rlogin, rsh, NCP, MQTT, VNC, IRC, XMPP, RADIUS, and logins with NTLM over HTTP.

### Changed
- Uses SwiftFlow 0.22 and SwiftPacket 0.12.
- **Breaking:** `service` of `conn.log` and `connection_state_remove` has `ntlm` besides the protocol with the login, such as `smb,ntlm`.

### Fixed
- A login with NTLM over HTTP no longer raises `login_attempt` for each of its requests. The first,
  which the server always answers with 401, counted as a failed login.

## [0.46.0] - 2027-01-02

### Added
- `logs --layout zeek` writes the logs as Zeek 9 does, with its columns, types, values and file
  headers, so that `zeek-cut` and other tools for Zeek's logs read them. These logs have Zeek's columns: `conn`, `http`,
  `dns`, `ssl`, `x509`, `ssh`, `quic`, `files`, `weird`, `smtp`, `ftp`, `dhcp`, `sip`, `kerberos`, `ldap`, `mysql`, `postgresql`,
  `redis`, `ntp`, `modbus`, `syslog` and `websocket`. Six more exist only in this layout: `ldap_search`, `smb_files`,
  `smb_mapping`, `smb_cmd`, `ntp_control` and `ntp_private`. Logs that Zeek does not have keep their
  columns, with Zeek's file headers. `--local-net` names the networks for `local_orig`, `local_resp` and
  `direction`. `Docs/Reporting.md` lists what differs from Zeek.
- `notice --layout zeek` and `ids --notice-layout zeek` write notices with the columns of Zeek's
  `notice.log`. `--suppress-for` keeps a notice from being repeated for some seconds: an hour with
  Zeek's layout, as in Zeek, and otherwise never.
- `logs --extract-dir` saves files to a folder, up to 100 MB each (`--extract-limit`) and 10 GB in
  all (`--extract-total`). It works with both layouts.
- SHA-1 hashes of files: in `files.log` with Zeek's layout, in `fileinfo` of EVE, as `sha1` of the
  policy event `file_hash`, and for matches with indicators.

### Changed
- Uses SwiftFlow 0.21.
- `files.log` and `file_hash` have bodies of HTTP and transfers of FTP that were cut off or have
  gaps, with `missing_bytes` and without hashes.
- An established TCP connection stays open for 5 silent minutes, as in Zeek, not one. With
  `--timeout`, for five times as long as that says.
- **Breaking:** `conn_state` can be `S2`, `S3`, `SHR` and `RSTRH` too, with Zeek's meaning. `history`
  starts with `^` if the first packet was an answer.

### Fixed
- `conn.log` counts the acknowledgment of the last FIN. Most closed connections had one packet too few.
- Requests after a gap in the capture are in the logs, if the receiver acknowledged the missing bytes.
  They were often lost.
- `dhcp.log` has the request that follows a refusal.
- `redis.log` hides a quoted password with spaces completely. Its second word was shown.

## [0.45.0] - 2027-01-02

### Added
- Rules can use `bsize` on a buffer, and `startswith` and `endswith` on `content`. Rules with them
  did not run before. Content with `endswith` is looked for in single packets, not across TCP
  segments.
- Traffic that a switch mirrors with ERSPAN type I is read.

### Changed
- Uses SwiftFlow 0.20 and SwiftPacket 0.11.1.
- **Breaking:** `service` in `conn.log` and in `connection_state_remove` has every protocol of a
  connection, as in Zeek: `smtp,ssl` after STARTTLS, `http,websocket`, or `ssl,http2` with
  `--key-log`. Before, the last one replaced the others. Policies that compare `service` with `==`
  may need `contains`.
- `app_proto` of an EVE `flow` record is `tls`, as in Suricata, not `ssl`. If there are several
  protocols, it is the last.

## [0.44.0] - 2027-01-01

### Added
- `--key-log` opens SSL 3.0 to TLS 1.1, TLS 1.2 with CBC, CCM, Triple DES and RC4, and LDAP that
  Kerberos or NTLM seals. `--keytab` reads a Kerberos keytab file.
- `logs` writes `sflow.log` with the packets that switches sample, and `sflow_counters.log` with the
  counters of their interfaces.
- `files.log` has files of SMB and SFTP that were moved in part or out of order. Its new last
  column `missing_bytes` says how much was not seen. `file_hash` has it too.
- Attachments of mail above 4 MiB are in `files.log`.
- `conn.log` names a QUIC connection that continues from another port, and `details` has the first
  connection.
- Captures of raw IP, PPP, FDDI and NFLOG, and frames with VN-Tag and PBB headers, are read.
  Every command warns about frames that it could not read, and names their link type or EtherType.
- QUIC is recognized on every port.
- `ids` runs rules for `ssh`, `smb`, `smtp`, `imap`, `pop3`, `ftp`, `ldap`, `krb5`, `mysql`,
  `pgsql`, `redis`, `sip`, `dhcp`, `ntp` and the other protocols that `logs` covers. A rule that
  names only the protocol alerts once for a connection. New buffers are `ssh.proto`,
  `ssh.software`, `ssh.hassh`, `ssh.hassh.server` and `smb.share`.

### Fixed
- `pass` rules suppress alerts instead of raising them. They go before all other rules. A rule about
  addresses alone, an application protocol, or the content of a TCP stream lets the rest of the
  connection pass, and others only the packet. Alerts raised before the match stay.
- `ids` counts rules for a protocol that it does not know among those that will not match.
- Rules for an application protocol with content but no buffer, such as
  `alert http … (content:"x";)`, never matched. They now look at the packets of connections with
  that protocol.
- `flow:to_server` and `flow:to_client` follow the direction of the connection. `to_server` matched
  the packets of both sides, and `to_client` matched none, in rules with `->`.

### Changed
- Use SwiftFlow 0.19.x.
- The hashes of a file are unset if a part of it was not seen. `fileinfo` in EVE then has no
  `sha256`.

## [0.43.0] - 2027-01-01

### Added
- `--key-log` for `logs`, `ids` and `notice` reads what is inside encrypted connections:
  TLS 1.2, TLS 1.3, QUIC, SSH and SMB. `http.log`, `files.log` and the other logs then
  include it. HTTP/3 requests are in `http.log`.
- `logs` writes `websocket.log`, `ftp_data.log` and `netflow.log`, and with keys
  `ssh_auth.log`, `ssh_channel.log`, `ssh_forward.log` and `sftp.log`. `netflow.log` has the
  flows that routers report with NetFlow 5, NetFlow 9 or IPFIX.
- `files.log` has the mail messages and attachments of SMTP, IMAP and POP3, files of SMB and
  FTP, and the name of each file in the new last column `filename`.
- `conn.log`, `http.log`, `dns.log`, `ssl.log`, `ssh.log`, `quic.log` and the logs of commands
  have a new last column `details`: an object in JSON, and a list of `name=value` in TSV.
- `login_attempt` covers MySQL and PostgreSQL, and SSH if its keys are given.

### Changed
- Use SwiftFlow 0.18.x. `mysql.log` and `postgresql.log` have a line for each login and command.
- With keys, `conn.log` names the protocol inside an encrypted connection, such as `http`.
- `logs` needs 7 to 8% more processor time for office and web traffic. It is up to 40% more where
  mail and files of SMB and FTP prevail, because these files are now read and hashed.

## [0.42.0] - 2026-12-31

### Added
- `logs` writes `sip.log`, `dhcp.log`, `ntp.log`, `syslog.log`, `coap.log`, `modbus.log`,
  `bgp.log` and `tacacs.log`. `monitor` reports these protocols too, and `conn.log` names
  their services.
- `logs --tacacs-secret-file` takes the secret of a TACACS+ server. Without it,
  `tacacs.log` only tells what kind of question was asked.
- Policy events for each of them, such as `sip_request`. `login_attempt` covers SIP and
  TACACS+.
- `mysql.log` includes sessions with zlib compression.

### Changed
- Use SwiftFlow 0.17.x and SwiftPacket 0.10.x. `ssl.log` names more cipher suites, and
  `weird.log` no longer lists valid NTP control messages and SIP keep-alives.

## [0.41.0] - 2026-12-31

### Added
- `logs` writes `smtp.log`, `imap.log`, `pop3.log`, `ftp.log`, `smb.log`, `kerberos.log`,
  `ldap.log`, `mysql.log`, `postgresql.log` and `redis.log`, with one line for each command
  and its answer. Passwords are replaced by `***`. `monitor` reports these commands too.
- The policy language counts events, different values and totals in a time window
  (`count`, `add` and `sum` with `within`), finds events at regular times (`pace`), and
  allows table keys with several parts. See [Docs/Policy.md](Docs/Policy.md).
- Policy events for each command of these protocols, such as `smb_request`, and
  `login_attempt` for accepted and refused logins. `dns_request` has `query_length` and
  `query_parent`, and connections and requests say whether each side is local.
- `policy/detect.policy` and `rules/detect.rules` find scans, password guessing, beacons,
  tunnels, floods, large uploads and attacks on web, mail, SMB and Kerberos servers.
- `ids` says how many rules cannot match because they use something that is not supported.
- `kerberos.log` includes Kerberos over UDP.

### Changed
- Use SwiftFlow 0.16.x.

### Fixed
- A QUIC connection without an answer has the service `quic` in `conn.log`.
- `weird.log` has a `content_gap` when the last bytes before the end of a TCP connection
  are missing.
- A QUIC handshake with a retry on a slow path keeps the cipher and other values of the
  server in `quic.log`.
- Mail, FTP, LDAP, MySQL and PostgreSQL sessions that turn to TLS appear in `ssl.log` and
  `x509.log`. `conn.log` gives their service as `ssl`.
- `conn.log` names the service of IMAP, POP3, SMB, Kerberos, LDAP, database and Redis
  connections, and of all of them on ports of their own choice.

## [0.40.0] - 2026-12-31

### Added
- `missed_bytes` in `conn.log`, after `conn_state`, counts TCP bytes that were sent but
  are not in the capture. The TSV form gets one more column, so scripts that read
  columns by position must be adjusted.

### Changed
- Use SwiftFlow 0.15.x. A TLS handshake whose certificate the client rejects and
  a QUIC handshake that the server refuses are now errors, and an SSH host key
  that arrives in its own packet is reported.

### Fixed
- SSH, TLS and HTTP on a port of another protocol, such as SSH on 443, appear in their logs.
- `orig_bytes` and `resp_bytes` in `conn.log` counted a retransmitted TCP byte more
  than once. They now follow the sequence numbers, as in Zeek.
- Clear-text HTTP/2 on an HTTP port such as 8080 was logged as one HTTP/1.1
  request `PRI *`. Its requests now appear in `http.log` and EVE, and reach
  rules, policies and intel matching. `conn.log` names the service `http2`.

## [0.39.0] - 2026-12-30

### Added
- `ids` finds rule content that is split across TCP segments. `StreamInspector`
  matches `tcp` and `ip` content rules against the reassembled stream, keeping
  2,048 earlier bytes for each direction. Rules about one packet, such as
  `dsize` and `flags`, do not change.
- `AnalysisEngine.run` can pass on the reassembled TCP streams.

### Changed
- Use SwiftFlow 0.13.x.
- The fast-pattern matcher uses a flat table in place of dictionaries. `ids`
  took 27–53% less time than 0.38.0 on a capture of 165,960 packets, including
  the new stream matching.

### Fixed
- DNS over TCP appears in `dns.log`, EVE and policy events. The `dns` command
  reports it too, and its default filter is now `port 53`.
- `orig_ip_bytes` and `resp_ip_bytes` in `conn.log` leave out the Ethernet
  header, as Zeek does. They were 14 bytes too large for each packet.
- `dns.log` names all common record types and response codes, and shows an
  incremental zone transfer as one transaction.

## [0.38.0] - 2026-12-29

- Use SwiftFlow 0.12.x and SwiftPacket 0.7.x. SwiftBeatZeek and SwiftBeatEVE
  provide the reporting APIs removed from SwiftFlow. Keep the same SwiftBeat
  imports and CLI commands when upgrading from 0.37.x.

## [0.37.0] - 2026-12-29

### Changed
- Adopt SwiftFlow 0.10.x and SwiftPacket 0.6.x. Import SwiftBeatCapture for
  capture helpers. SwiftBeatCore and SwiftBeatDetect no longer require libpcap.
- Move Zeek and EVE schemas to SwiftBeatZeek and SwiftBeatEVE. See the
  [migration guide](Docs/Reporting.md) before upgrading log consumers.
- Preserve all transaction buffers and both file directions for inspection.
  Match JA4 and JA4S with `ja4.hash` and `ja4s.hash`, and check QUIC SNI
  and fingerprints against intelligence feeds.
- TCPFlags now aliases SwiftFlowCore.TCPFlagSet. Its raw value is UInt16. Detection still matches the eight control bits.

### Fixed
- **Linux build**: `ElasticsearchOutput` now conditionally imports
  `FoundationNetworking`, where `URLSession`/`URLRequest`/
  `HTTPURLResponse` live in swift-corelibs-foundation. Verified in the
  `swift:6.1` container (the CI image): full build + 212 tests pass.

## [0.36.1] - 2026-07-10

### Changed
- **Dependencies resolve by version, not branch** — closing §14
  recommendation #1 (the "biggest operational risk"). SwiftFlow is tagged
  `0.1.0` (pinning SwiftPacket `from: "0.2.0"` itself), and SwiftBeat
  pins `SwiftFlow from: "0.1.0"` and `SwiftPacket from: "0.2.0"`. The
  resolved revisions are unchanged; upstream pushes can no longer move
  this build.

## [0.36.0] - 2026-07-10

Unify the capture bridge on SwiftFlow — the last duplicated code. The
migration that started in 0.33.0 is complete: SwiftBeat now contains only
what belongs at its altitude (rules, policy, log schemas, CLI).

### Changed
- **`SwiftPacketBridge.swift` forwards to SwiftFlow's identical seam**:
  `openFileSource`/`openLiveSource`/`captureLossReport` are thin forwards,
  `FileSource`/`CaptureLossReport` are typealiases, and `defragmented(_:)`
  wraps SwiftFlow's `.defragmented()` adapter. Only interface enumeration
  (`availableInterfaces`) still calls SwiftPacket directly — SwiftFlow has
  no device seam.
- A datagram reassembled from fragments is now delivered as a bare IP
  packet (`LinkType.raw`, decoded natively by the standard registry)
  instead of re-framed in a synthetic Ethernet header — SwiftFlow's
  cleaner design. No consumer noticed: all defrag call sites feed
  SwiftFlow's decode-once session, and the fragmentation tests pass
  unchanged.

### Removed
- SwiftBeat's `DefragmentingPackets` adapter (fast-path fragment check,
  synthetic Ethernet re-framing) and the ~100-line `openFileSource` body —
  all SwiftFlow's now. 212 tests, all green.

## [0.35.0] - 2026-07-10

Complete the command migration: `flows` and `tcp` — the last two commands
on SwiftBeat's own stateful machinery — now run on SwiftFlow's
`FlowEngine`, using the `activeFlows` and `stream` events added upstream
for exactly this.

### Changed
- **`flows` runs on `FlowEngine`'s `.activeFlows` cadence + `.flow`
  events.** Records and byte accounting are unchanged; the reported time
  window is now *capture time* (packet timestamps) instead of processing
  wall-time, so replaying a pcap reports the window the traffic actually
  spanned — and `--interval` reports now fire during file replay, which
  the old wall-clock tracker never could.
- **`tcp` runs on `FlowEngine`'s `.stream` feed (`streamEvents: true`).**
  Output is byte-identical. The stream-event vocabulary
  (`TCPStreamEvent`/`TCPConnectionID`/`TCPDirection`/`TCPCloseReason`)
  is now SwiftFlow's, re-exported under the same names.

### Removed
- The flow tracker and TCP reassembler (SwiftFlow's now):
  `FlowTracker`, `FlowSample`, the old `FlowCollector` internals,
  `TCPReassembler`, `TCPStream`, `TCPSegment`, `TCPSeq`, and their unit
  tests (the end-to-end collector tests remain, now exercising the
  engine-backed collectors). 212 tests, all green.

### Notes
- Every stateful path in SwiftBeat is now SwiftFlow's. The one remaining
  duplication is the thin capture bridge
  (`openFileSource`/`defragmented`/`captureLossReport`), tracked in
  `Docs/SwiftFlowPlan.md` §13.

## [0.34.0] - 2026-07-09

Continue the SwiftFlow migration now that the upstream recommendations
landed (SwiftPacket `0.2.0` tag; SwiftFlow's `activeFlows`/`stream`
events, `Transaction.communityID`, `requestFile`/`responseFile`, and the
external-alert EVE type).

### Changed
- **`http`, `tls`, `monitor`, `conn`, and `dns` now run on SwiftFlow's
  `FlowEngine`.** Their collectors (`AnalysisCollector`,
  `ConnectionCollector`, `DNSTransactionCollector`) were reimplemented as
  thin wrappers over the decode-once engine, keeping their
  `run(source, emit:)` shape and summary types, so the commands and their
  output pipelines are unchanged. Verified: identical http/dns/conn
  output, same Community IDs.
- **EVE records carry SwiftFlow's `Transaction.communityID`** instead of
  recomputing it — SwiftBeat's `CommunityID` is deleted.
- Depends on SwiftPacket's `gopacket-parity` branch (= the `0.2.0` tag),
  matching SwiftFlow's requirement; `main` upstream was reset to the
  pre-0.2.0 build, so a branch pin is required until SwiftFlow pins the tag.

### Removed
- The now-duplicated engine SwiftFlow provides: the HTTP/TLS/SSH analyzers
  and HTTP framer, the analyzer registry + `AnalysisCollector` internals,
  `ConnectionTracker`, the DNS tracker, `CommunityID`, the file
  hasher/MIME sniffer, `ByteScanner`, the dead `DetectionDriver`, and the
  per-packet decode accessors in `SwiftPacketBridge.swift`
  (`packetInspection`/`connectionPacket`/`dnsMessageView`/`packetWeirds`).
  Their unit tests moved with them (coverage is SwiftFlow's): ~15 source
  files and 7 test files removed; the suite is 230 tests, all green.

### Notes — still remaining
- **`flows` and `tcp`** stay on SwiftBeat's `FlowTracker` /
  `TCPReassembler`. The unblocking SwiftFlow events now exist
  (`activeFlows`, `stream`); what remains is display-format plumbing
  (the `flows` capture-relative time window, the `tcp` byte preview).
- **The capture bridge** (`openFileSource`/`defragmented`/…) still
  duplicates SwiftFlow's; switching to SwiftFlow's needs `import SwiftFlow`
  across the CLI/test call sites. Both are tracked in
  `Docs/SwiftFlowPlan.md` §13.

## [0.33.0] - 2026-07-09

Adopt **SwiftFlow** — the stateful monitoring middle layer — for the
core analysis path.

### Changed
- **`AnalysisEngine` now runs on SwiftFlow's `FlowEngine`.** The
  `ids`, `logs`, and `notice` commands — the security-critical,
  most-used path — decode each packet **once** (SwiftFlow's
  `DecodedSession` over `StackDecoder`) instead of the 4–5 redundant
  decodes SwiftBeat did per packet. A single new adapter
  (`SwiftFlowAdapter.swift`) translates SwiftFlow's neutral `FlowEvent`
  (`packet`/`flow`/`transaction`/`file`/`weird`) into SwiftBeat's
  `NetworkEvent`, so the detection engine, policy layer, log renderers,
  and CLI are unchanged. Verified byte-identical: the same Community IDs,
  file hashes, conn/files/eve output, alerts, and intel notices as
  before, with all 306 tests green.
- **Dependencies:** added `SwiftFlow` (tracking `main`); bumped
  `SwiftPacket` to the `main` revision SwiftFlow requires (it now ships
  the stateless HTTP framer in `HTTP.swift` — one of the "push pure
  functions down into SwiftPacket" recommendations, realized upstream).

### Notes — remaining migration (follow-up)
- The standalone commands `http`/`tls`/`monitor`/`dns`/`conn` still run
  on SwiftBeat's own analyzers/trackers/collectors; `flows`/`tcp`/`sniff`
  use features SwiftFlow doesn't yet expose (periodic active-flow
  snapshots, raw reassembled-stream preview). Migrating the first group
  and deleting the now-duplicated engine code (analyzers, registry,
  `ConnectionTracker`, `DNSTransactions`, `CommunityID`, `Files`
  hasher/sniffer, `ByteScanner`) — plus their unit tests, whose coverage
  moves to SwiftFlow — is a mechanical follow-up tracked in
  `Docs/SwiftFlowPlan.md`. It was left out of this change to keep the
  suite green rather than land a large cascading deletion.

## [0.32.0] - 2026-07-09

Track C complete — the Zeek-depth work lands.

### Added
- **Bounded policy state / live-capture expiry (Phase 33).** Policy `@`
  tables (keyed by address, they grow without bound on a live capture)
  now evict oldest-first past a per-table cap. `swiftbeat notice
  --max-state <n>` sets it; the default is 100000 on live capture and
  unbounded for a finite pcap read. Closes the README's last "future
  work" item.
- **Linux CI.** The workflow now builds and runs the full suite on the
  `swift:6.0` Linux container (with `libpcap-dev`) in addition to macOS.
  All platform-specific code — CryptoKit vs swift-crypto, `inet_pton`
  via Darwin vs Glibc — is behind `#if canImport` guards, verified by
  audit.

### Notes
- **AF_PACKET fanout is deferred.** SwiftPacket provides
  `AFPacketCapture` with `PACKET_FANOUT` on Linux, but wiring a
  Linux-only capture backend can't be built or tested from the macOS
  development host, so it is left as a documented follow-up rather than
  shipped untested. The Linux CI job above is the foundation for adding
  it safely.

## [0.31.0] - 2026-07-09

### Added
- **Community ID (Phase 32).** Every `conn.log` record and EVE event now
  carries the Community ID v1 flow hash (`1:base64(sha1(…))`) — the
  deterministic 5-tuple fingerprint Zeek and Suricata produce
  identically, so a flow can be correlated across tools. Verified
  against the spec's canonical test vector; both directions of a flow
  hash the same. IPv4 and IPv6, via `inet_pton`.
- **Intel framework.** `swiftbeat notice --intel <feed>` loads a
  Zeek-style indicator feed (TSV: `indicator  Intel::TYPE  source`) and
  raises `Intel::Match` notices when observed traffic hits it — DNS
  query names, TLS SNI, connection addresses, TLS JA3 fingerprints, and
  downloaded-file MD5/SHA-256 hashes. Runs as its own bus sink alongside
  the policy engine.

### Changed
- EVE records' `community_id` field now holds the real flow hash (it
  previously carried SwiftBeat's internal UID); `conn.log` gains a
  trailing `community_id` column.

### Notes
- **A `flow_id` / SwiftBeat-UID field in EVE was not added back.** EVE
  now carries the standard Community ID for correlation; the internal
  UID still links the Zeek-style logs to each other.

## [0.30.0] - 2026-07-09

### Added
- **SSH analyzer + `ssh.log` (Phase 31).** A new analyzer parses the
  cleartext SSH identification banners and the KEXINIT algorithm lists:
  `ssh.log` records the client/server version strings and the **HASSH /
  HASSHServer** fingerprints (MD5 of the `kex;enc;mac;compression`
  lists — the SSH analogue of JA3). No decryption.
- **Dynamic protocol detection (DPD).** The analyzer registry no longer
  dispatches by port alone: a connection on an unregistered port is held
  until its first client bytes arrive, then matched by content —
  `matchesContent` recognizes HTTP method tokens, TLS record headers,
  and the `SSH-` banner. So HTTP on 8081, TLS on 9443, or SSH on 2222 is
  analyzed like any standard-port connection; genuinely unknown content
  is left alone.
- New `ProtocolAnalyzer.matchesContent(_:)` (default false); HTTP, TLS,
  and SSH implement it. `TransactionField` gains the SSH banner/HASSH
  fields (log/policy-only).

### Notes
- **An `ssh.hassh` detection buffer is deferred.** The HASSH fingerprints
  are logged and available to policy now; exposing them as a rule sticky
  buffer (à la `ja3.hash`) is a small follow-up if rule authors want it.

## [0.29.0] - 2026-07-09

### Added
- **Files framework (Phase 30).** Files transferred over HTTP are now
  extracted, hashed, and typed:
  - **`files.log`** — one record per HTTP response body: a Zeek-style
    `fuid`, the connection `uid`, `source` (HTTP), sniffed `mime_type`,
    `total_bytes`, and **MD5 + SHA-256**.
  - The body is **stream-hashed in full** as it's reassembled — the
    hashes cover the whole file even though the detection buffer stays
    capped at 4 KiB — so a 10 MB download is hashed without buffering it.
  - **MIME sniffing** by magic number (PNG/JPEG/GIF/PDF/ZIP/gzip/ELF/PE/
    …, with a printable-ASCII → `text/plain` fallback).
  - **`fileinfo` EVE records** (`swiftbeat logs --eve`) alongside the
    `http` record, in Suricata's shape (`fileinfo.magic`/`sha256`/…).
  - **`file_hash` policy event** — carries `fuid`/`mime_type`/`md5`/
    `sha256`; `policy/sample.policy` flags executable downloads
    (`Files::Executable_Download`).
- swift-crypto is now a direct dependency of `SwiftBeatCore` (system
  CryptoKit on Apple platforms, swift-crypto on Linux — the same split
  SwiftPacket uses).

### Notes
- **Request-body (upload) files and on-disk extraction (`filestore`) are
  deferred.** Phase 30 hashes HTTP *response* bodies — the canonical
  "malware downloaded over HTTP" case; hashing uploads and writing file
  bytes to disk are natural follow-ups on the same machinery.

## [0.28.0] - 2026-07-09

Track C begins — deepening Zeek parity.

### Added
- **`weird.log` (Phase 29).** `swiftbeat logs` now writes a Zeek-style
  `weird.log` of protocol anomalies the analyzer can't attribute to a
  normal event:
  - `bad_IP_checksum` — an IPv4 header whose checksum doesn't verify.
  - `decode_failure` — a malformed or truncated header the decoder gave
    up on (carrying the decoder's reason).
  - `content_gap` — a TCP reassembly gap the reassembler abandoned
    (capture loss), with the byte count.
  A new `NetworkEvent.weird` case carries these on the bus; detection is
  gated behind `AnalysisEngine(weirdDetection:)` (on for `logs`, off for
  `ids`/`notice`, so they pay nothing for it).
- **`notice.log` from `ids` (Phase 29).** `swiftbeat ids --notice-log
  <file>` writes a Zeek `Notice` per alert (note
  `Signature::Sensitive_Signature`), closing the README's oldest
  detection "future" item — signature matches now feed the notice
  framework, alongside the policy-driven notices from `swiftbeat notice`.

### Notes
- **TCP/UDP checksum weirds are deferred.** They need the IP
  pseudo-header assembled per segment; the IPv4 header check above is the
  clean, self-contained start. Reassembled (defragmented) datagrams are
  re-checksummed by the library, so they never trip `bad_IP_checksum`.

## [0.27.0] - 2026-07-09

Track B complete — the rule language now covers the practical Suricata
detection set.

### Added
- **Datasets (Phase 28).** Match a sticky buffer against a large set
  loaded from a file — the efficient way to run blocklists:
  - **`dataset:isset` / `dataset:isnotset`** against a `type string`
    set file (one base64-encoded entry per line, the Suricata format).
    E.g. `dns.query; dataset:isset,baddomains,type string,load
    domains.lst` alerts on any query whose name is in the file.
  - **`datarep`** — the same, but each entry carries a reputation score
    (`base64value,score` lines) the rule compares against
    (`datarep:name,>,50,type string,load rep.lst`).
  - Files are loaded once per name at engine construction and shared
    (immutably) across the capture; a missing or malformed file yields
    an empty set instead of crashing, so a bad feed never takes down the
    engine.

### Notes
- **Stateful `dataset:set`/`save`, hash/IP key types, and `iprep`
  (categorized IP reputation) are deferred.** `set`/`save` need a
  mutable cross-capture store (like the flowbits work); `iprep` needs a
  separate host-reputation table. Rules using them defer safely. The
  read-only string-membership path above covers the dominant
  blocklist-matching use case.

## [0.26.0] - 2026-07-09

### Added
- **EVE JSON event records (Phase 27).** Beyond the existing `alert`
  records, `swiftbeat logs --eve <file>` now writes a Suricata-style
  `eve.json` with `http`, `dns`, `tls`, and `flow` event types
  interleaved — the flat 5-tuple envelope (`src_ip`, `dest_port`,
  `proto`, `app_proto`, `community_id`) plus a nested object per type
  (e.g. `dns.answers`, `tls.ja3.hash`, `flow.pkts_toserver`). Drops
  straight into eve.json tooling.
- **`fast.log` output.** `swiftbeat ids --fast-log <file>` writes
  Suricata's classic one-line-per-alert format
  (`… [**] [1:sid:rev] msg [**] [Classification: …] [Priority: N] {PROTO}
  src:sp -> dst:dp`).
- **`classification.config`.** `swiftbeat ids --classification <file>`
  loads Suricata's classtype table; alert `category` (EVE) and the
  fast.log `Classification`/`Priority` fields are filled from it, with a
  rule's own `priority:` taking precedence.
- **Multiple rule files.** `-S` / `--rules` is now repeatable
  (`ids -S a.rules -S b.rules`); errors and counts accumulate across
  files.

### Notes
- **Live rule reload on `SIGHUP` and periodic `stats` EVE records are
  deferred.** Both are live-capture-operational features (SwiftBeat is
  pcap-first today) and are tracked with the live-capture state-expiry
  work already on the roadmap.

## [0.25.0] - 2026-07-09

### Added
- **Extended HTTP inspection buffers (Phase 26).** The HTTP analyzer now
  populates four more sticky buffers, so their rules move from deferred
  to enforced:
  - **`http.header`** — the request's header lines (start line
    excluded), for matching things like a scanner `User-Agent`.
  - **`http.cookie`** — the request `Cookie` value.
  - **`http.request_body`** / **`http.response_body`** — message bodies,
    captured up to a 4 KiB inspect limit and correctly de-chunked for
    `Transfer-Encoding: chunked`.
  - (`http.stat_code` / `http.host` / `http.user_agent` were already
    populated; all now round-trip end to end.)
- `HTTPDirectionParser` retains the header block and a bounded body
  slice instead of discarding body bytes; `TransactionField` gains
  `httpHeader`.

## [0.24.0] - 2026-07-09

### Added
- **Cross-rule flow state (Phase 25).** Two rules can now coordinate on
  the same connection:
  - **`flowbits`** — `set`/`unset`/`toggle` a named bit when a rule
    matches, `isset`/`isnotset` to gate another rule, and `noalert` to
    manage bits silently (the classic "set on login response, alert on
    later admin request" pattern).
  - **`flowint`** — named integer counters with mutating ops (`=`, `+`,
    `-`) and comparison gates (`==`, `!=`, `<`, `<=`, `>`, `>=`) plus
    `isset`/`notset`; an unset counter reads as 0.
  - State lives in a `FlowbitStore` keyed by the canonical
    (bidirectional) `FlowKey`, so a bit set on a client→server packet is
    visible on the server→client reply, and it is shared across the
    packet and transaction detection paths for the life of an `ids` run.
    Without a store, `isset` never matches and setters stay silent — a
    safe degradation for unit callers.

### Notes
- **`xbits` (host-tracked bits with expiry) are deferred to a later
  phase.** Unlike flow-scoped state, they need per-host tracking and
  timeouts — infrastructure closer to the live-capture state-expiry work
  already on the roadmap. Rules using `xbits` continue to defer safely.

## [0.23.0] - 2026-07-09

Track B begins — deepening Suricata rule-language parity.

### Added
- **Payload & header keywords (Phase 24).** Five new rule keywords, each
  moving matching rules out of the "deferred for unsupported keyword"
  bucket and into real enforcement:
  - **`dsize`** — payload byte length (`dsize:>1400`, ranges too), on
    the packet path.
  - **`ttl`** — IPv4 TTL / IPv6 hop limit (`ttl:<5`). `PacketInspection`
    now carries `ipTTL`.
  - **`flags` / `tcp.flags`** — TCP control bits with Suricata's
    `+`/`*`/`!` modifiers and a `,mask` ignore list (`flags:SF`,
    `flags:+S`, `flags:SA,CE`). `PacketInspection` carries `tcpFlags`
    (a new `TCPFlags` OptionSet in core).
  - **`urilen`** — length of the `http.uri` buffer, on the transaction
    path.
  - **`pcre`** — regular expressions via Swift `Regex`, matched against
    the sticky buffer in effect (or the `U`/`H`/`P`/`Q` buffer
    selectors), with `i`/`m`/`s` flags and `!` negation. Buffers are
    matched as Latin-1 so byte offsets stay faithful to the wire.
    Unsupported modifiers (e.g. `R` relative) defer the rule rather than
    under-match it.
- The `dsize`/`ttl`/`flags` reuse the `NumericTest`/spec parsers and are
  routed strictly to the packet path: a rule combining them with an
  app-layer buffer is deferred (there is no packet to test on the
  transaction path).

### Notes
- **`isdataat`, `byte_test`, `byte_jump` are deferred to a later phase.**
  Unlike the keywords above, they operate relative to the content-match
  cursor, which means threading match position through
  `ContentEvaluator` — a refactor better done on its own. Rules using
  them continue to defer safely (no false positives).

## [0.22.0] - 2026-07-09

### Added
- **IP defragmentation (Phase 23).** Every analysis command (`flows`,
  `conn`, `dns`, `tcp`, `http`, `tls`, `monitor`, `logs`, `notice`,
  `ids`) now runs its source through SwiftPacket's `IPDefragmenter`:
  fragments are buffered (never delivered downstream) and the completed
  datagram arrives once, re-framed for decoding. Content rules can no
  longer be evaded by fragmenting the payload, and flows/DNS see whole
  datagrams. A byte-level fast path skips the defragmenter for packets
  that provably aren't fragments; `sniff` stays raw on purpose — it
  shows the wire as-is.
- **Capture-loss reporting.** After a live capture, `sniff`, `ids`, and
  the `http`/`tls`/`monitor` runner print the kernel's counters
  (received / dropped / interface-dropped, with a drop rate) to stderr
  via `LiveCapture.statistics()` — Zeek's `capture_loss` in spirit.

### Fixed
- The `dns` command's default filter now includes non-first IPv4
  fragments (`udp port 53 or (ip[6:2] & 0x1fff != 0)`) — a port filter
  alone drops the fragments the defragmenter needs, silently losing
  fragmented DNS messages.

### Evaluated
- **`StackDecoder` fast path**: measured at **1.96×** `Packet.decode`
  (448 vs 880 ns/packet on this machine, SwiftPacket's own benchmark).
  Not adopted yet: SwiftBeat's per-packet accessors and collectors are
  built around `Packet`/`layer(_:)`, and the decode is not the
  dominant per-packet cost next to reassembly and matching. Adoption is
  sketched as a follow-up in `Docs/ZeekSuricataParity.md`.

## [0.21.0] - 2026-07-09

### Added
- **Structured DNS answers (Phase 22).** DNS transactions carry
  `dnsAnswers: [DNSAnswerInfo]` — owner name, type mnemonic, rendered
  rdata (typed A/AAAA/CNAME/TXT/MX/SRV/SOA decoding from SwiftPacket),
  and TTL:
  - **`dns.log`** now has Zeek's shape: `answers` is the rdata vector
    ("93.184.216.34", "10 mail.example.com") and a `TTLs` vector rides
    alongside — replacing the former integer answer count.
  - **Policy**: `dns_request` gains `answer_rdata` (comma-joined rdata,
    for `contains` matching on resolved addresses); the `answers` count
    field is unchanged.

### Changed
- Query type and rcode names now come from SwiftPacket's full IANA
  tables (`typeName`, `responseCodeName`, RFC 3597 `TYPEn` fallback);
  the local lookup tables in `SwiftPacketBridge.swift` are deleted.

## [0.20.0] - 2026-07-09

### Added
- **X.509 certificates end to end (Phase 21)** — closing the README's
  oldest "future work" item, with SwiftPacket doing the DER parsing:
  - **`x509.log`**: one Zeek-style record per chain certificate
    (fingerprint, version, serial, subject/issuer, validity window, key
    and signature algorithms, key length, SAN DNS names), linked to the
    connection by `uid`. Written by `swiftbeat logs` alongside the
    other streams.
  - **`ssl.log`** gains `subject` and `issuer` columns (leaf cert).
  - **Detection buffers** `tls.cert_subject`, `tls.cert_issuer`,
    `tls.cert_serial`, and `tls.cert_fingerprint` (SHA-1,
    colon-separated as in Suricata).
  - **Policy**: `ssl_established` gains `cert_subject`, `cert_issuer`,
    `cert_fingerprint`, `self_signed`, `cert_expired`, and
    `cert_chain_len`; `policy/sample.policy` raises
    `SSL::Self_Signed_Cert` and `SSL::Expired_Cert` notices.
  - `TransactionEvent.certificates` carries the chain as plain
    `CertificateInfo` values (leaf first), excluded from JSON output
    like the detection buffers.
- Certificates are visible for TLS ≤ 1.2 only — 1.3 encrypts them; its
  events simply have no certificate fields, as in Zeek.

## [0.19.0] - 2026-07-09

### Added
- **TLS via SwiftPacket's decoder (Phase 20).** The analyzer's
  hand-rolled record/hello parser is replaced by the library's `TLS`
  decoder, which brings GREASE-aware fingerprinting for free:
  - **JA3/JA3S** fingerprints on every handshake event, matched by new
    `ja3.hash` / `ja3s.hash` sticky buffers in the rule language and
    surfaced to policy as `ja3`/`ja3s` fields.
  - `ssl.log` gains `next_protocol` (the server-selected ALPN, as in
    Zeek), `ja3`, and `ja3s` columns; version/cipher now travel as
    typed fields instead of being re-parsed from the rendered response.
  - `ssl_established` policy events gain `ja3`, `ja3s`, and
    `next_protocol`.
- The analyzer now buffers the TLS ≤ 1.2 server flight until the
  certificate message (or a ChangeCipherSpec / close) arrives, and
  parses certificate chains into `X509Certificate`s — the raw material
  for Phase 21's `x509.log`. TLS 1.3 handshakes (encrypted
  certificates) settle at the ServerHello, as before.

### Changed
- `TransactionField` gains `tlsJa3`/`tlsJa3s` (detection buffers) and
  `tlsVersion`/`tlsCipher`/`tlsAlpn` (log/policy fields); the
  field→buffer mapping is now optional so log-only fields never leak
  into rule matching.

### Removed
- The local `TLSHandshakeParser` and its ClientHello/ServerHello
  structs (superseded by SwiftPacket's).

## [0.18.0] - 2026-07-09

Built on SwiftPacket 0.2.0-dev (`cfbdc25`), whose decode pipeline this
phase begins to harvest.

### Added
- **ICMP identity (Phase 19).** The bridge reads `Packet.ipProtocol` and
  the `ICMPv4`/`ICMPv6` layers, so ICMP traffic finally has a name:
  - `alert icmp` rules now fire, with new `itype:`/`icode:` keywords
    (exact, `<`, `>`, and exclusive `min<>max` forms via `NumericTest`);
    the ICMP message payload is content-matchable.
  - `conn.log` and `swiftbeat flows` track ICMP conversations — an echo
    request and its reply fold into one connection, with the type/code
    reported Zeek-style in the `id.orig_p`/`id.resp_p` columns.
  - Other IP protocols keep their IANA identity ("gre", "esp",
    "proto-253") instead of collapsing into "other".
- **pcapng input.** `openFileSource` detects the container: classic pcap
  keeps the streaming libpcap path (kernel-compiled filters); pcapng —
  and any link type SwiftPacket decodes, e.g. Linux SLL from
  `tcpdump -i any` — goes through the pure-Swift `CaptureFileReader`,
  with trailing BPF filters evaluated in userspace (`BPFProgram`).
- **VLAN-tagged traffic** decodes through to its inner flow (802.1Q
  sits between Ethernet and IP in the decode chain), verified by test.
- UDP packets expose their payload to raw-content rules (previously
  only TCP payloads were matchable).

### Changed
- `PacketInspection` gains `icmpType`/`icmpCode`; `ConnectionPacket`
  carries them so the tracker can report Zeek-style ports.
- `openFileSource` returns `FileSource` (was `PcapFileReader`); its
  `packets()` remains an async sequence of `CapturedPacket`, so callers
  are source-compatible.

## [0.17.0] - 2026-07-07

### Added
- **Richer DNS on the event bus (Phase 18).** `AnalysisEngine` now runs
  the paired `DNSTransactionTracker` (query↔response correlated by
  transaction ID) instead of the per-packet query bridge, so DNS events
  carry the response code and answer count, not just the name.
- **`dns.log` gains `qtype`, `rcode`, `answers`** columns, and the
  `dns_request` policy event gains `qtype`/`rcode`/`answers` fields — so
  a policy can react to, say, a burst of `NXDOMAIN` per source
  (`policy/sample.policy` now shows this).
- `DNSMessageView.queryName` (the raw queried name) and `DNSFields` (a
  small parser for the analyzer's DNS summary strings).

### Changed
- The DNS tracker stamps the `dns.query` detection buffer onto its
  events, so content matching on `dns.query` is unaffected by the switch
  to paired transactions; DNS detection now fires on pairing (or query
  timeout) rather than per packet.
- The detection engine (`SwiftBeatDetect`) is untouched.

### Notes
- **TLS x509 (subject/issuer/validity) is deferred.** It requires
  parsing the certificate handshake message (ASN.1/DER), a substantial
  addition to the TLS analyzer, and SwiftPacket does not expose it
  today. `ssl.log`/`ssl_established` remain version/cipher/SNI.

## [0.16.0] - 2026-07-07

### Added
- **Stateful policy language (Phase 17).** Scripts now have memory, so
  policy can count and correlate across events:
  - `@name` scalar state and `@name[key]` table state, keyed by any
    expression (e.g. `@scans[id.orig_h]`), read in expressions or
    written as targets.
  - `set <target> = <expr>;` to assign, `count <target>;` to increment a
    counter (scalar or table cell).
  - `if … { } else { }`.
  State persists across events for the life of a run (`PolicyState`), so
  thresholds like "5 half-open connections from one source → notice" are
  expressible. `policy/sample.policy` now includes an address-scan
  detector.
- `PolicyValue.isTruthy` (for `if @counter` conditions) and
  `PolicyState.incrementTable`.

### Changed
- `PolicyStatement.ifStatement` now carries an else body; the language
  interpreter threads `inout PolicyState` through evaluation. The engine,
  value model, events, and notice output are unchanged.

## [0.15.0] - 2026-07-07

### Added
- **Embedded policy language (Phase 16).** A small language — lexer,
  recursive-descent parser, tree-walking interpreter — that compiles a
  script into `PolicyHandler`s the existing engine runs unchanged. The
  language is purely a frontend; the value model, events, actions, and
  notice output are all Phase 15's.
- **Grammar.** `event <name> { … }` handlers containing `if <expr> { … }`
  and `notice <note> <message>;`. Expressions: bare fields (true when
  set), `!`, `&&`, `||`, comparisons (`== != < > <= >=`), `contains`,
  parentheses, string/number literals, and dotted field names
  (`id.resp_h`). `#` line comments.
- `PolicyProgram(source:)` parses (surfacing `PolicyParseError` with a
  line number) and `install(into:)` registers the handlers.
- **`swiftbeat notice --policy <file>`** loads handlers from a script
  instead of the built-ins; `policy/sample.policy` is a runnable
  example.

## [0.14.0] - 2026-07-07

### Added
- **Policy layer + notice framework (Phase 15).** A Swift-native policy
  engine built as the host for a future embedded language. The seam is
  the handler type `(PolicyEvent, inout PolicyState) -> [Action]`: Swift
  closures satisfy it today, interpreted script would produce the same
  type later, and the engine runs both identically.
- **Reified primitives.** `PolicyValue` (the dynamic value type:
  string/count/double/bool/address/port/interval/unset), `PolicyEvent`
  (a named event with a by-name field record), `Action` (`.notice`,
  `.log`), and `PolicyState` (keyed values + tables carried across
  events).
- **Semantic event surface.** `PolicyEvent.from(_:)` adapts the coarse
  bus events into named events — `http_request`, `dns_request`,
  `ssl_established`, `connection_state_remove` — that policies subscribe
  to by name. Raw packets raise no policy event.
- **`Notice` + `notice.log`** and `StandardPolicies`, a starter set in
  Swift (missing User-Agent, absent SNI) proving the API and templating
  what the language will express.
- **`swiftbeat notice`.** Runs the policy engine over a capture off the
  event bus and writes notices (TSV or `--notice-log FILE`), each
  carrying the connection UID.

### Notes
- The detection engine (`SwiftBeatDetect`) is untouched; the policy
  layer is a separate consumer of the same bus.

## [0.13.0] - 2026-07-07

### Added
- **Logging framework (Phase 14).** `LogSet` subscribes to the analysis
  bus and writes one typed, columnar log per protocol — `conn.log`,
  `http.log`, `dns.log`, `ssl.log` — into a directory, TSV with a header
  or JSON lines (`LogFormat`). Every line carries the connection UID, so
  a request in `http.log` links back to its `conn.log` record. A
  protocol with no traffic leaves no file.
- **Typed records.** `HTTPLogRecord` (method/host/uri/user_agent/
  status_code/duration), `SSLLogRecord` (version/cipher/server_name from
  the handshake — no decryption), and `DNSLogRecord` (query-level), each
  built from a `TransactionEvent`, Codable with Zeek field names
  (`id.orig_h`, …) and a matching TSV `logLine`/`logHeader`.
- **`swiftbeat logs`.** Writes the full Zeek-style log set from one pass:
  `swiftbeat logs -r capture.pcap [--log-dir DIR] [--json]`.
- `TransactionEvent.inspectionText(_:)` decodes an inspection buffer as
  UTF-8 for logging.

### Notes
- `dns.log` is query-level: the bus carries per-packet DNS queries, so
  rcode/answers/qtype await routing the paired DNS tracker through the
  bus. The detection layer (`SwiftBeatDetect`) is untouched — an
  exhaustive `TransactionField` switch lives there, so no field was
  added.

## [0.12.0] - 2026-07-07

### Added
- **Event bus (Phase 13).** A small `EventBus` publishes typed
  `NetworkEvent`s — `.packet`, `.transaction`, `.connection` — so what
  observes traffic is decoupled from what acts on it, the Zeek pattern.
- **Unified `AnalysisEngine`.** One connection-aware pass over a capture
  drives connection tracking, packet inspection, and TCP/DNS app-layer
  reassembly. It runs connection-first, so every transaction — including
  a per-packet DNS query — is stamped with its connection UID before it
  is published.
- **UID correlation across streams.** `TransactionEvent` now carries an
  optional `uid` (emitted in JSON), linking each transaction to its
  `conn.log` record. `ConnectionTracker` gained `uid(for:)` and
  `noteService(_:for:)`, so a connection's `service` becomes
  analyzer-derived (`http`, `ssl`, `dns`) rather than a port guess.
- **`ids --conn-log <file>`.** The detection run can now also write a
  Zeek-style `conn.log` from the same pass, and its summary reports the
  connection count.

### Changed
- `ids` is rewired onto `AnalysisEngine` + `EventBus`: the detection
  engine subscribes as a sink and receives a connection-correlated
  stream. It is otherwise **unchanged** — the Suricata layer was not
  touched. Alerts are identical to 0.11.0 for the same input.

### Removed
- `DetectionDriver`, superseded by `AnalysisEngine` (it was internal
  glue used only by `ids`).

## [0.11.0] - 2026-07-07

### Added
- Phase 12 begins the Zeek-style analysis layer (entirely in
  `SwiftBeatCore`; the detection engine is untouched).
- **Connection UIDs + `conn.log`.** `ConnectionTracker` follows
  bidirectional connections and emits Zeek-style `ConnectionRecord`s: the
  5-tuple with a stable base62 UID (`ConnectionUID`), per-direction byte
  and packet counts, duration, and a TCP-state summary (`conn_state` +
  `history`) derived from SYN/ACK/FIN/RST flags. A first-cut `service` is
  inferred from the responder port.
- **`swiftbeat conn`** emits `conn.log` from a pcap or live interface, as
  tab-separated lines (with a header) or JSON (`--json`).
- `connectionPacket(from:registry:)` bridges a captured packet into the
  tracker's input.

### Notes
- `conn_state`/`history` are a pragmatic subset of Zeek's; `orig_bytes`/
  `resp_bytes` are L4 payload (TCP-accurate, 0 for UDP), and ICMP shows
  as `other` until SwiftPacket exposes the IP protocol number.
- The UID is the correlation key later phases will thread through
  transaction and alert records, letting connection context feed the
  existing detection engine without changing it.

## [0.10.0] - 2026-07-07

### Added
- Phase 11 completes the detection engine roadmap.
- **EVE JSON output** — `EveAlert` renders an alert in Suricata's
  `eve.json` alert-event shape (`event_type`, `src_ip`/`dest_port`,
  nested `alert` with `signature_id`/`severity`/`action`). `ids --eve`
  emits it to the console and `--output-file`, so the stream drops into
  eve.json tooling. `drop`/`reject` map to `blocked`; priority maps to
  `severity` (default 3).
- **Thresholding** — `threshold` and `detection_filter` are now parsed
  (`ThresholdSpec`) and enforced by a stateful `ThresholdGate`
  (`limit`/`threshold`/`both`/`detection_filter`, tracked by
  src/dst/rule/flow over a count+time window). These rules were
  previously deferred as uninterpreted; they now load and rate-limit
  correctly. The `ids` summary reports how many alerts were
  rate-limited.

### Notes
- Suppression via a threshold.conf and live rule reload (SIGHUP) are out
  of scope here: reload is effectively a value-type rebuild of the
  engine, and file-based suppression is a natural follow-on.

## [0.9.4] - 2026-07-07

### Added
- Phase 10b flow enforcement completes Phase 10. `flow:to_server` /
  `flow:to_client` are now enforced rather than ignored:
  - **Transaction path** — against the transaction's data direction
    (`InspectableTransaction.toServer`); `established` is satisfied by a
    completed transaction.
  - **Packet path** — against the orientation in which the header
    matched (`HeaderMatcher.match` now reports `.forward`/`.reversed`);
    `established`/`stateless` are approximated as satisfied, since a
    payload-bearing packet is effectively established.
- `Rule.flowSpec` exposes a rule's `flow` constraint.

### Changed
- The engine skips a candidate whose flow direction doesn't match,
  removing a class of false positives (e.g. a `to_client` rule firing on
  a request). Rules without `flow` are unaffected.

## [0.9.3] - 2026-07-07

### Added
- Phase 10a fast-pattern prefilter. `MultiPatternMatcher` is a build-once
  Aho–Corasick automaton; `PrefilterIndex` selects each rule's fast
  pattern (an explicit `fast_pattern` content, else the longest positive
  content) and, per buffer, reports which rules' fast patterns are
  present. The engine now fully evaluates only those candidates plus the
  unconditional rules (header-only or negated-content-only).
- `DetectionEngine.Stats.fastPatternRules` counts rules carrying a fast
  pattern; `ids --stats` reports it.

### Notes
- The prefilter is case-insensitive and can only over-select, so the
  full content check (case, depth, offset, ordering) still runs on every
  candidate — emitted alerts are identical to a linear scan, just reached
  after far fewer full evaluations.

## [0.9.2] - 2026-07-07

### Added
- Phase 9b activates the transaction path against live traffic. The HTTP
  and TLS analyzers now expose app-layer buffers alongside their events
  (`http.method`, `http.uri`, `http.host`, `http.user_agent`,
  `http.status`, `tls.sni`), and DNS query packets expose `dns.query`.
- `DetectionDriver` drives one capture stream through both paths at once:
  every packet becomes a `PacketInspection` (header/payload rules), and
  reassembled connections plus DNS queries become `TransactionEvent`s
  (content rules on sticky buffers).
- `swiftbeat ids` now fires the ~app-layer rules that were counted but
  idle in 9a; its summary reports packets, inspected, transactions, and
  alerts, and `--stats` breaks out packet vs. transaction rule routing.
- `InspectableTransaction(event:)` maps an analyzer event's buffers to
  rule buffer kinds; `TransactionEvent` gained a Codable-excluded
  `inspectionFields` map and a public initializer.

### Notes
- `inspectionFields` is excluded from JSON output, so monitoring
  (`http`, `tls`, `monitor`, `dns`) emits the same schema as before.

## [0.9.1] - 2026-07-07

### Added
- Phase 9a content matching: `ContentEvaluator` implements `content`
  matching with `nocase`, `depth`, `offset`, `distance`, `within`,
  negation, and multi-content grouping per buffer.
- The engine now matches payload content on the packet path: a
  `tcp`/`udp`/`ip` rule with `content` on the raw payload fires when the
  bytes are present, no longer deferred. Rules with app-layer buffers
  (`http.uri`, `dns.query`, `tls.sni`) are routed to a new transaction
  path.
- `DetectionEngine.inspect(_:at:)` matches a completed
  `InspectableTransaction` (buffers + 5-tuple) — built and tested here,
  fed from live analyzers in Phase 9b.

### Notes
- 9a is self-contained in `SwiftBeatDetect` (no analyzer changes). 9b
  refactors the app-layer analyzers to emit buffers and wires the
  transaction path into `swiftbeat ids`.

## [0.9.0] - 2026-07-07

### Added
- Phase 8 detection engine: `DetectionEngine` matches rule headers
  (protocol, address/port specs with CIDR, direction) against packets
  and emits structured `Alert`s. Rules are bucketed by protocol as a
  first prefilter.
- `swiftbeat ids -r <pcap> -S <rules>` (also `-i` for live) — the
  first alerting path, printing fast.log-style lines or `--json`, with
  `--home-net`, `--output-file`, `--quiet`, and `--stats`.
- `PacketInspection` (core) exposes a packet's matchable fields via the
  bridge; `VariableTable` resolves `$HOME_NET`-style variables (RFC1918
  defaults); `HeaderMatcher` handles CIDR/list/range/negation and
  `->`/`<>` orientation.

### Notes
- Header-only phase: a rule fires only if it has no `content` (Phase 9)
  and no uninterpreted keywords, so alerts carry no payload-based false
  positives. `flow` is permitted but not yet enforced. ICMP packets
  currently surface as a generic transport (SwiftPacket exposes no ICMP
  layer yet), so `alert icmp` rules await one bridge addition.

## [0.8.0] - 2026-07-07

### Added
- Phase 7 rule language: a new `SwiftBeatDetect` library that parses a
  subset of Suricata/Snort rule syntax into a typed model — header
  (action, protocol, address/port specs with CIDR/list/range/negation,
  direction) and options (meta, `content` with hex and escapes,
  position/case modifiers, sticky buffers and legacy content
  modifiers, `flow`), preserving uninterpreted keywords rather than
  failing.
- `RuleSet` loads whole `.rules` files (line continuations, comments),
  collecting a per-rule parse error instead of aborting, with coverage
  stats (action/protocol/keyword frequency and an uninterpreted-keyword
  to-do list).
- `swiftbeat rules check <file> [--stats]` reports parse rate, errors
  with line context, and coverage — point it at the ET Open ruleset to
  measure how much parses.
- Sample ruleset at `rules/sample.rules`.

### Notes
- Validated against the Emerging Threats Open ruleset: all 50,099
  rules parse. The options tokenizer splits on unescaped semicolons
  (Suricata's actual rule), so a `msg` with an unescaped quote parses
  correctly; content decoding treats unknown and trailing backslashes
  as literal bytes, matching Suricata's leniency. `metadata` is
  interpreted as an informational field.

## [0.7.0] - 2026-07-07

### Added
- Phase 6b output pipeline: an `Output` protocol with three sinks —
  console (text or JSON lines), a newline-delimited JSON `FileOutput`,
  and a batching `ElasticsearchOutput` that ships to the `_bulk` API
  (with basic-auth-from-URL and an ingest `@timestamp` per doc).
- `OutputPipeline` fans events to all sinks over an `AsyncStream`, so
  capture and delivery run on separate tasks and a slow network output
  backs up the buffer rather than the packet loop.
- `http`, `tls`, and `monitor` gain `--output-file`, `--elasticsearch`,
  `--es-index`, and `--quiet`. Event output goes to stdout; the summary
  now goes to stderr, so `swiftbeat monitor --json > events.ndjson`
  yields clean NDJSON.
- Pure `ElasticsearchBulk.body(for:index:)` builder, unit-tested
  independently of any server.

## [0.6.0] - 2026-07-07

### Added
- Phase 6 analyzer registry: a `ProtocolAnalyzer` protocol and
  `AnalyzerRegistry` that dispatches each reassembled TCP connection to
  a per-connection analyzer by server port, so new protocols slot in
  without touching the collector. `AnalysisCollector` drives any
  registry off one packet stream.
- TLS handshake analyzer (`swiftbeat tls`): parses the cleartext
  ClientHello and ServerHello to report SNI, negotiated version, and
  cipher suite — no decryption. Handles fragmented handshakes and
  fatal alerts, backed by a bounds-checked `ByteScanner` for safe
  parsing of untrusted data.
- `swiftbeat monitor`: registers HTTP and TLS together and analyzes
  all TCP at once, with a per-protocol transaction breakdown.

### Changed
- HTTP analysis refactored from a monolithic multi-connection analyzer
  into a per-connection `HTTPConnectionAnalyzer` conforming to
  `ProtocolAnalyzer`; the connection lifecycle now lives in the
  registry. `swiftbeat http` runs through the registry like the others.

## [0.5.0] - 2026-07-07

### Added
- Phase 5 HTTP analyzer: `swiftbeat http` reassembles TCP connections,
  parses HTTP/1.x, and correlates each request with its response,
  reporting method, target, status, and round-trip latency as
  `TransactionEvent`s (the same schema DNS uses). Handles
  Content-Length, chunked, and until-close bodies, bodiless responses
  (HEAD/1xx/204/304), and pipelined keep-alive connections. Unanswered
  requests and unmatched responses are reported; `--json` emits JSON
  lines.
- `HTTPDirectionParser` (incremental, resumes mid-message across
  reassembly boundaries), `HTTPAnalyzer`, and `HTTPCollector` in
  `SwiftBeatCore`, chaining the Phase 4 reassembler into HTTP
  correlation.

## [0.4.0] - 2026-07-07

### Added
- Phase 4 TCP reassembly: `swiftbeat tcp` reconstructs each direction
  of a TCP connection into an ordered byte stream, handling
  out-of-order segments, retransmissions, and overlaps, with FIN/RST
  teardown and idle-timeout expiry. Reports per-connection byte counts
  and close reason; `--preview N` shows the first N reassembled bytes
  per direction as ASCII.
- `TCPReassembler` (pure value type), `TCPStream` (single-direction
  reassembly), `TCPSeq` (modular 32-bit sequence arithmetic), and the
  `TCPStreamEvent` stream that Phase 5's protocol analyzers will
  consume.
- Flexible TCP segment builder in the test fixture.

### Changed
- TCP timing uses real packet timestamps
  (`CapturedPacket.info.timestamp`) rather than wall-clock time, so
  idle timeouts and durations are correct when replaying `.pcap`
  files. Earlier collectors can adopt the same source later.

## [0.3.0] - 2026-07-07

### Added
- Phase 3 DNS transactions: `swiftbeat dns` correlates queries with
  responses by transaction ID + 5-tuple and reports each exchange with
  round-trip latency; unanswered queries (after `--timeout`, default
  10 s) and unmatched responses are reported too. Defaults to a
  kernel-side `udp port 53` filter; a trailing BPF expression
  overrides it. `--json` emits JSON lines.
- `TransactionEvent`: the shared request/response event schema that
  later protocol analyzers (HTTP, …) will reuse.
- `DNSTransactionTracker` (pure, timestamp-injected, deterministic
  tests) and `DNSTransactionCollector` in `SwiftBeatCore`; DNS field
  extraction quarantined in the SwiftPacket bridge.

## [0.2.0] - 2026-07-07

### Added
- Phase 2 flows: `swiftbeat flows` aggregates traffic into
  bidirectional 5-tuple flows with per-direction packet/byte counts
  from the initiator's perspective, periodic re-reporting of active
  flows (`--interval`, default 10 s), inactivity expiry (`--timeout`,
  default 30 s), and `--json` for JSON-lines output.
- `FlowTracker` in `SwiftBeatCore`: a pure value type driven by
  injected timestamps, so periodic and expiry behavior is
  deterministically testable; `FlowCollector` drives it from any
  `CapturedPacket` async sequence.
- DNS response frame (with a compressed-name answer) in the test
  fixture to exercise bidirectional aggregation.

### Changed
- Ctrl-C handling extracted into a shared helper used by both `sniff`
  and `flows`.

## [0.1.0] - 2026-07-07

### Added
- Phase 1 sniffer skeleton: `swiftbeat sniff` captures from a live
  interface (`-i`) or a `.pcap` file (`-r`), applies a trailing BPF
  filter expression tcpdump-style, honors `--count`, prints one-line
  per-packet summaries with IP/port endpoints, and ends with a
  packet/byte/protocol report.
- `swiftbeat interfaces` lists capture-capable devices.
- Graceful Ctrl-C: first interrupt stops the capture and prints the
  report, second force-quits.
- `Sniffer` engine in `SwiftBeatCore`, generic over any
  `AsyncSequence` of `CapturedPacket`, plus an in-memory pcap fixture
  builder so engine tests are deterministic and privilege-free.

## [0.0.1] - 2026-07-07

### Added
- Phase 0 bootstrap: SwiftPM package targeting macOS 13+ in Swift 6
  language mode.
- `SwiftBeatCore` library target with SwiftPacket dependency and
  `swiftbeat` executable target built on swift-argument-parser.
- Swift Testing suite with a SwiftPacket linkage smoke test.
- GitHub Actions CI (build + test on macOS), BSD 3-Clause license.
