# SwiftBeat

A passive network transaction monitor for macOS, in the spirit of
[Packetbeat](https://github.com/elastic/beats/tree/main/packetbeat),
built on [SwiftPacket](https://github.com/descendency/SwiftPacket) and
written in idiomatic Swift 6.

SwiftBeat watches network traffic and turns packets into structured
events: flows ("these two hosts exchanged 4.2 MB over 30 s") and
transactions ("this HTTP GET to /api took 47 ms and returned 200").

## Reporting libraries

SwiftBeat owns the Zeek and Suricata output schemas. Use `SwiftBeatZeek`
and `SwiftBeatEVE` directly with SwiftFlowCore events, or run `swiftbeat logs`
for file delivery. Capture helpers live in `SwiftBeatCapture`. See the
[reporting migration guide](Docs/Reporting.md) for imports and output changes.

## Requirements

- macOS 13 or later, or Linux with a Swift 6 toolchain
- Swift 6 toolchain (Xcode 16, or the open-source toolchain on Linux)
- libpcap (ships with macOS; `libpcap-dev` on Linux)

## Build & test

```sh
swift build
swift test
swift run swiftbeat --version
```

Reading `.pcap` files needs no special permissions. Live capture
(Phase 1+) requires access to the BPF devices (`/dev/bpf*`), which
means elevated privileges or a ChmodBPF-style setup — the same
approach Wireshark uses.

## Usage

```sh
# List capture-capable interfaces (no privileges needed).
swift run swiftbeat interfaces

# Read a capture file (no privileges needed).
swift run swiftbeat sniff -r capture.pcap

# Live capture (requires /dev/bpf* access; sudo or a ChmodBPF rule).
sudo swift run swiftbeat sniff -i en0

# Trailing BPF filter and a packet limit, tcpdump style.
sudo swift run swiftbeat sniff -i en0 -c 100 udp port 53

# Aggregate into flows; report active flows every 5 s, expire
# after 30 s idle, emit JSON lines.
sudo swift run swiftbeat flows -i en0 --interval 5 --json

# Flow accounting over a capture file (no privileges needed).
swift run swiftbeat flows -r capture.pcap

# Correlate DNS queries with responses; latency per exchange.
sudo swift run swiftbeat dns -i en0

# DNS transactions from a capture file, as JSON lines.
swift run swiftbeat dns -r capture.pcap --json

# Reassemble TCP connections; preview the first bytes each way.
sudo swift run swiftbeat tcp -i en0 --preview 64 tcp port 80

# Reassembly over a capture file (no privileges needed).
swift run swiftbeat tcp -r capture.pcap

# Correlate HTTP requests with responses; latency per exchange.
sudo swift run swiftbeat http -i en0

# HTTP transactions from a capture file, as JSON lines.
swift run swiftbeat http -r capture.pcap --json

# Inspect TLS handshakes (SNI, version, cipher) — no decryption.
sudo swift run swiftbeat tls -i en0

# Analyze all TCP protocols at once, dispatched by port.
sudo swift run swiftbeat monitor -i en0

# Ship HTTP + TLS transactions to a file and to Elasticsearch.
sudo swift run swiftbeat monitor -i en0 \\
    --output-file events.ndjson \\
    --elasticsearch http://localhost:9200 --es-index swiftbeat

# Write typed logs for every protocol into a folder.
swift run swiftbeat logs -r capture.pcap --log-dir logs
# The same with the columns and file headers of Zeek, for zeek-cut and similar tools.
swift run swiftbeat logs -r capture.pcap --log-dir logs --layout zeek
# Save the files of HTTP, FTP, SMB, SFTP and mail too, up to 100 MB each.
swift run swiftbeat logs -r capture.pcap --log-dir logs --extract-dir files

# Include what is inside encrypted connections, with the keys of the
# session (SSLKEYLOGFILE, and lines for SSH, SMB and LDAP). --keytab takes
# the keys of LDAP servers.
swift run swiftbeat logs -r capture.pcap --key-log keys.txt --log-dir logs

# Look for attacks: patterns across many events, and content.
swift run swiftbeat notice -r capture.pcap --policy policy/detect.policy
# As Zeek's notice.log, without repeating a notice within an hour.
swift run swiftbeat notice -r capture.pcap --layout zeek
swift run swiftbeat ids -r capture.pcap -S rules/detect.rules

# A rule can name any protocol that the logs cover, and `pass` rules suppress
# the alerts of other rules:
#   alert ssh any any -> $HOME_NET any (msg:"Paramiko"; ssh.software; content:"paramiko"; sid:1;)
#   pass ip 10.0.0.9 any -> any any (msg:"Our own scanner"; sid:2;)
# `ids` says how many rules use something that is not supported.

# Clean NDJSON on stdout (summary goes to stderr).
swift run swiftbeat http -r capture.pcap --json --quiet --output-file out.ndjson
```

Each packet prints as one line; Ctrl-C (or the `-c` limit, or end of
file) stops the capture and prints totals plus a per-protocol
breakdown. The [policy guide](Docs/Policy.md) describes how to write your own
detections.

## Architecture

The package splits into a thin CLI and a testable engine:

- `swiftbeat` — the executable. Argument parsing and process
  lifecycle only.
- `SwiftBeatCore` — the engine. Flow accounting, TCP reassembly,
  protocol analyzers, and the output pipeline all land here, so every
  interesting code path is testable against pcap fixtures without
  privileges.

## Roadmap

- [x] **Phase 0** — Bootstrap: SwiftPM package, SwiftPacket dependency, CI, license, passing tests.
- [x] **Phase 1** — Sniffer skeleton: long-running daemon, interface + BPF filter options, packet summaries, signal handling.
- [x] **Phase 2** — Flows: 5-tuple flow table, byte/packet accounting, periodic and final flow records.
- [x] **Phase 3** — DNS transactions: correlate queries and responses, response times, transaction event schema, JSON output.
- [x] **Phase 4** — TCP reassembly: connection table, per-direction ordered streams, out-of-order/retransmission/gap handling, expiry.
- [x] **Phase 5** — HTTP analyzer: request/response parsing, correlation, transaction events end to end.
- [x] **Phase 6a** — Analyzer registry: `ProtocolAnalyzer` protocol, port dispatch, TLS analyzer, `monitor` command.
- [x] **Phase 6b** — Output pipeline: `Output` protocol, console/file/Elasticsearch sinks, async-stream delivery.

### Detection engine (NIDS)
- [x] **Phase 7** — Rule language: typed model + parser for a Suricata-syntax subset (`SwiftBeatDetect`), `rules check` CLI.
- [x] **Phase 8** — Header matching + `DetectionEngine` + first alerts (`swiftbeat ids`).
- [x] **Phase 9a** — Content matching engine + payload matching on the packet path.
- [x] **Phase 9b** — App-layer buffers (`http.uri`/`dns.query`/`tls.sni`) from live analyzers.
- [x] **Phase 10a** — Fast-pattern prefilter (Aho–Corasick MPM), per-buffer candidate narrowing.
- [x] **Phase 10b** — Flow enforcement (`to_server`/`to_client`/`established`) on both paths.
- [x] **Phase 11** — Alert output (EVE JSON) + `threshold`/`detection_filter` rate limiting.
- [x] **Phase 12** — Zeek-style connection tracking + `conn.log` (`swiftbeat conn`); UID correlation key.
- [x] **Phase 13** — Event bus: one loop publishes typed `.packet`/`.transaction`/`.connection` events; transactions carry the connection UID; detection subscribes as a sink. `ids --conn-log`.
- [x] **Phase 14** — Zeek-style logging framework: typed `http.log`/`dns.log`/`ssl.log`/`x509.log` (+ `conn.log`) off the event bus (`swiftbeat logs`).
- [x] **Phase 15** — Swift-native policy layer + notice framework (`swiftbeat notice`): value model, semantic events, reified actions — the host for a language.
- [x] **Phase 16** — Embedded policy language: a lexer/parser/interpreter compiling scripts into `PolicyHandler`s (`swiftbeat notice --policy`).
- [x] **Phase 17** — Stateful policy language: `@` scalar/table state, `set`/`count`, `else` — correlation across events (scan detection).
- [x] **Phase 18** — Richer DNS on the bus (paired tracker → `qtype`/`rcode`/`answers` in `dns.log` and `dns_request`), `dns.query` buffer preserved.

### Track A — harvesting the SwiftPacket 0.2.0 update
- [x] **Phase 19** — Decode breadth: ICMP identity (`alert icmp` + `itype`/`icode`, ICMP in `conn.log`/flows), pcapng & SLL input, VLAN inner flows, IANA protocol names.
- [x] **Phase 20** — TLS via SwiftPacket's decoder: JA3/JA3S, ALPN, version/cipher names in `ssl.log`; `ja3.hash`/`ja3s.hash` buffers.
- [x] **Phase 21** — x509: `x509.log`, cert fields in `ssl.log`, `tls.cert_*` buffers, expired/self-signed notices.
- [x] **Phase 22** — Structured DNS rdata in `dns.log` and policy.
- [x] **Phase 23** — IP defragmentation, capture-loss stats, decode fast path (benchmarked 1.96×; adoption deferred).

### Track B — Suricata detection parity
- [x] **Phase 24** — Payload/header keywords: `dsize`, `ttl`, `flags`/`tcp.flags`, `urilen`, `pcre` (`byte_test`/`byte_jump`/`isdataat` deferred to a later phase).
- [x] **Phase 25** — Cross-rule state: `flowbits` and `flowint` (`xbits` deferred — needs host-tracking + expiry).
- [x] **Phase 26** — More HTTP buffers: `http.header`, `http.cookie`, `http.request_body`/`http.response_body` (de-chunked, bounded).
- [x] **Phase 27** — EVE breadth: `flow`/`dns`/`tls`/`http` EVE records, `fast.log`, `classification.config`, multi-file rules (`stats` EVE + SIGHUP reload deferred).
- [x] **Phase 28** — Datasets: `dataset:isset`/`isnotset` and `datarep` (string sets; stateful `set`/`save`, hash/IP types, and `iprep` deferred).

### Track C — Zeek depth
- [x] **Phase 29** — `weird.log` (bad checksums, decode failures, reassembly gaps) + `notice.log` from `ids`.
- [x] **Phase 30** — Files framework: `files.log`, MIME sniff, SHA-256/MD5, `fileinfo` EVE, `file_hash` policy (saved to disk with `logs --extract-dir`).
- [x] **Phase 31** — Dynamic protocol detection + SSH analyzer (`ssh.log`, HASSH).
- [x] **Phase 32** — Intel framework + Community ID.
- [x] **Phase 33** — Linux build/test (CI) + live policy-table expiry (AF_PACKET fanout deferred — untestable from the macOS host).

- [ ] **Future** — `notice.log` from `ids`; live-capture state expiry for policy tables; `byte_test`/`byte_jump`/`isdataat` (need a content-cursor refactor); `xbits` (need host-tracking + expiry); live rule reload + `stats` EVE (live-capture operational). See `Docs/ZeekSuricataParity.md` for Track C.

## License

BSD 3-Clause. See [LICENSE](LICENSE).
