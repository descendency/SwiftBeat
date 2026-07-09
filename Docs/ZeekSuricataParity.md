# Zeek / Suricata parity — gap analysis and plan

*Written 2026-07-09, against SwiftPacket `main` @ `cfbdc25` (the 0.2.0-unreleased
update) and SwiftBeat 0.17.0 (Phase 18). All 202 tests pass on the new
revision; no deprecation warnings; the bridge layer needed no changes.*

## What the SwiftPacket update gives us

The 0.2.0 update is directly aimed at network-monitoring consumers. The
capabilities SwiftBeat is not yet using, roughly in order of leverage:

| SwiftPacket capability | What it unlocks in SwiftBeat |
| --- | --- |
| `Packet.ipProtocol`, ICMP enrichment (`isError`, echo id/seq, `quotedFlow`) | `alert icmp` rules; ICMP in `conn.log`/flows; unreachable-to-connection correlation |
| `TLS` layer: ClientHello/ServerHello with SNI, ALPN, versions, **JA3/JA3S** | Replace the hand-rolled `TLSAnalyzer` parser; JA3 in `ssl.log`; `ja3.hash`/`tls.version` detection buffers |
| `X509Certificate(der:)` + `TLSStreamAssembler` cert chains | `x509.log`, cert fields in `ssl.log`, `tls.cert_subject`/`tls.cert_serial`/fingerprint buffers, expired/self-signed notices |
| Structured DNS answers (typed rdata, `typeName`, `responseCodeName`) | Richer `dns.log` answers; delete SwiftBeat's local qtype/rcode tables |
| `IPDefragmenter` | Fragmentation-evasion resistance in front of detection (both Zeek and Suricata defrag) |
| VLAN/Q-in-Q, GRE, VXLAN, ERSPAN, MPLS, PPPoE decoders | Seeing inner flows on trunked/tunneled links instead of one opaque blob |
| `CaptureFileReader` (pcapng, either byte order, ns timestamps), Linux SLL | Accept pcapng and `tcpdump -i any` files |
| `LiveCapture.statistics()` (received/dropped) | Zeek-style `capture_loss` / Suricata-style `stats` reporting |
| `StackDecoder` (allocation-free, ~2× faster) | Per-packet hot path performance |
| DHCPv4/v6, NTP decoders | `dhcp.log`, `ntp.log` |
| Linux support + `AFPacketCapture` (fanout) | SwiftBeat on Linux; multi-core capture |
| swift-crypto (now a transitive dependency) | File hashing for a files framework |

## Feature-gap analysis

### vs. Zeek

Already have: `conn.log` with states + UIDs, `http.log`/`dns.log`/`ssl.log`,
an event-driven policy language with stateful tables (`@` scalars/tables,
`set`/`count`), a notice framework.

Missing:

- **`x509.log`** and certificate details in `ssl.log` (README lists this as
  future work; the library now does the hard part).
- **`notice.log` from `ids`** (also already listed as future work).
- **`weird.log`** — protocol anomalies (bad checksums, truncated headers,
  gaps) currently vanish or are only counters.
- **File analysis framework** — `files.log`, MIME sniffing, hashes, extraction
  of HTTP bodies to disk.
- **Dynamic protocol detection (DPD)** — analyzers dispatch by port; Zeek
  detects HTTP on 8080 or TLS on 8443 by content.
- **More analyzers** — SSH (`ssh.log` — version/HASSH from the cleartext
  banner exchange), DHCP, NTP; later SMTP/FTP.
- **Intel framework** — match indicators (domains, IPs, hashes, JA3) from
  feeds inside policy events.
- **Community ID** flow hash for cross-tool correlation.
- **`capture_loss.log` / stats.**
- Policy-language conveniences: `when`/timeouts, table expiry on live capture
  (listed as future work), function definitions.

### vs. Suricata

Already have: a rule-language subset (header matching, `content` with
modifiers, `nocase`, sticky buffers `http.uri`/`http.method`/
`http.user_agent`/`dns.query`/`tls.sni`, `flow`, `threshold`/
`detection_filter`), Aho–Corasick MPM prefilter, EVE JSON alerts.

Missing:

- **Keywords:** `pcre`, `byte_test`/`byte_jump`/`byte_extract`, `isdataat`,
  `dsize`, `ttl`, `itype`/`icode`, `tcp.flags`, `urilen`.
- **Cross-rule state:** `flowbits`, `flowints`, `xbits`.
- **Buffers:** `http.host`, `http.header`, `http.request_body`,
  `http.response_body`, `http.stat_code`, `tls.version`, `tls.cert_subject`,
  `tls.cert_issuer`, `ja3.hash`, `ja3s.hash`.
- **`alert icmp`** (bridge surfaces ICMP as `.other(0)`; one-line fix now).
- **EVE record types beyond `alert`:** `flow`, `dns`, `tls`, `http`, `stats`,
  `fileinfo`. Also `fast.log`.
- **Datasets / IP reputation**, `classification.config`, rule reload on
  signal.
- **Defrag + anomaly ("decoder event") rules.**
- **File extraction and `filestore`.**

## Plan of action

Phases continue SwiftBeat's numbering (next is 19). Track A harvests the
library update (small diffs, immediate value — the bridge pattern keeps each
one contained). Track B deepens Suricata parity, Track C Zeek parity; B and C
are independent of each other after A.

### Track A — harvest the SwiftPacket update ✅ (shipped 2026-07-09, v0.18.0–v0.22.0)

All five phases below are implemented and tested. One deliberate
deviation: `StackDecoder` was benchmarked (1.96× `Packet.decode`) but
not adopted — SwiftBeat's accessors and collectors are built around
`Packet`/`layer(_:)`, and decode is not the dominant per-packet cost.
Adopting it means giving the bridge accessors (`packetInspection`,
`connectionPacket`, `FlowSample`, `DNSSample`) a shared
`DecodedStack`-based decode per packet — worth doing as its own phase
if profiling ever shows decode on top.

- **Phase 19 — Decode breadth.** Use `Packet.ipProtocol` in the bridge so
  ICMP (and any L4) gets real identity: `alert icmp` rules with
  `itype`/`icode`, ICMP flows and `conn.log` entries (Zeek semantics:
  type/code as ports), `icmp` proto in rules. Accept pcapng and Linux SLL
  input by switching file input to `CaptureFileReader`. Key inner flows
  through VLAN/tunnel layers.
- **Phase 20 — TLS on the library decoder.** Replace `TLSAnalyzer`'s
  hand-rolled parser with SwiftPacket's `TLS`/`TLSStreamAssembler`. `ssl.log`
  gains negotiated version names, cipher names, ALPN, JA3/JA3S. New detection
  buffers: `tls.version`, `ja3.hash`, `ja3s.hash`. Policy `ssl_established`
  event gains `ja3`.
- **Phase 21 — x509.** Consume certificate chains from the assembler;
  `X509Certificate` → `x509.log` (Zeek schema), cert fields in `ssl.log`,
  `tls.cert_subject`/`tls.cert_issuer`/`tls.cert_serial`/
  `tls.cert_fingerprint` buffers, and policy notices for expired/self-signed
  certs. (Closes a README "Future" item.)
- **Phase 22 — DNS rdata.** Use `typeName`/`responseCodeName`/
  `rdataDescription` and typed MX/SRV/SOA/TXT records; delete the local
  tables in `SwiftPacketBridge.swift`. `dns.log` answers become structured;
  policy gets typed answer access.
- **Phase 23 — Robustness & performance.** `IPDefragmenter` in front of the
  event loop (defeats fragmentation evasion of content rules);
  `LiveCapture.statistics()` → periodic stats + `capture_loss` reporting;
  evaluate `StackDecoder` for the per-packet hot path (bench first: the
  library claims ~2×).

### Track B — Suricata detection parity ✅ (shipped 2026-07-09, v0.23.0–v0.27.0)

All five phases implemented and tested. A handful of sub-features were
deliberately deferred where they needed infrastructure disproportionate
to their value; each defers *safely* (the rule sits out rather than
under-matching), and all are recorded under "Deferred" below.

- **Phase 24 — Payload keywords.** ✅ `dsize`, `ttl`, `flags`/`tcp.flags`,
  `urilen`, and `pcre` (Swift `Regex`, Latin-1 buffers, `i/m/s` + `U/H/P/Q`
  buffer selectors, `!` negation). *Deferred: `byte_test`/`byte_jump`/
  `isdataat` — they operate relative to the content-match cursor, which
  means threading match position through `ContentEvaluator`.*
- **Phase 25 — Cross-rule state.** ✅ `flowbits`
  (set/unset/toggle/isset/isnotset/noalert) and `flowint` counters, keyed
  by the canonical `FlowKey` and shared across the packet and transaction
  paths. *Deferred: `xbits` — host-tracked bits with expiry.*
- **Phase 26 — Buffers.** ✅ `http.header`, `http.cookie`, and de-chunked
  `http.request_body`/`http.response_body` (4 KiB inspect limit), fed from
  the HTTP analyzer.
- **Phase 27 — EVE breadth.** ✅ `flow`/`dns`/`tls`/`http` EVE records
  (`logs --eve`), `fast.log`, `classification.config`, and repeatable
  `-S` rule files. *Deferred: periodic `stats` EVE and SIGHUP rule reload
  — both live-capture-operational, tied to the live-state-expiry work.*
- **Phase 28 — Datasets.** ✅ `dataset:isset`/`isnotset` and `datarep`
  against base64 `type string` set files, loaded once and shared. *Deferred:
  stateful `set`/`save`, hash/IP key types, and `iprep`.*

### Track C — Zeek depth ✅ (shipped 2026-07-09, v0.28.0–v0.32.0)

All five phases implemented and tested (306 tests). Deferrals — all
documented in the CHANGELOG, all defer safely:

- **Phase 29 — Notices & weird.** ✅ `notice.log` from `ids`
  (`--notice-log`, alerts → `Signature::Sensitive_Signature` notices) and
  `weird.log` (`bad_IP_checksum`, `decode_failure`, `content_gap`), gated
  behind `AnalysisEngine(weirdDetection:)`. *Deferred: TCP/UDP checksum
  weirds (need per-segment pseudo-header assembly).*
- **Phase 30 — Files framework.** ✅ HTTP response bodies stream-hashed
  (MD5 + SHA-256, full body) and MIME-sniffed → `files.log`, `fileinfo`
  EVE, `file_hash` policy event. *Deferred: request-body (upload) files
  and on-disk `filestore` extraction.*
- **Phase 31 — Dynamic protocol detection + SSH.** ✅ Content-based
  dispatch (`matchesContent`: HTTP methods, TLS record header, SSH
  banner) for off-port services; SSH analyzer → `ssh.log` with
  HASSH/HASSHServer. *Deferred: an `ssh.hassh` rule buffer.*
- **Phase 32 — Intel & correlation.** ✅ Community ID v1 in `conn.log`
  and EVE (verified against the spec vector); intel framework
  (`notice --intel`) matching domains/addresses/JA3/file-hashes →
  `Intel::Match` notices.
- **Phase 33 — Linux & scale.** ✅ Bounded policy-table state
  (`notice --max-state`, closing the README's last future item) and a
  Linux CI job (`swift:6.0` + libpcap-dev) with a platform-compatibility
  audit. *Deferred: `AFPacketCapture` fanout — a Linux-only capture
  backend can't be built or tested from the macOS dev host; the Linux CI
  job is the foundation for adding it safely.*

### Housekeeping

- SwiftPacket now has a `0.1.0` tag, but the update lives in unreleased
  `0.2.0` — keep tracking `main` until `0.2.0` tags, then pin `exact:`.
- SwiftBeat's own `TCPReassembler` overlaps SwiftPacket's new one. Ours is
  tested and integrated; consolidation is optional and only worth doing if a
  Phase 20/23 change would otherwise duplicate work (e.g. adopting
  `TLSStreamAssembler` end-to-end).
