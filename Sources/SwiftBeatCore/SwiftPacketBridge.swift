import Foundation
import SwiftPacket

// ─────────────────────────────────────────────────────────────────────
// SwiftPacket bridge — the ONLY file allowed to call SwiftPacket APIs
// that aren't exercised elsewhere, so upstream changes break here and
// nowhere else.
//
// All signatures below are verified against SwiftPacket's source
// (public API dump, 2026-07-07): LiveCapture.init(interface:config:),
// Devices.all() -> [Interface], CapturedPacket.data: Data, and the
// DNS layer's raw UInt8/UInt16 code fields.
// ─────────────────────────────────────────────────────────────────────

/// A capture-file source: classic pcap via libpcap (streaming, with
/// kernel-compiled filters) or pcapng via SwiftPacket's pure-Swift
/// reader (which also understands Linux SLL and other link types), with
/// the filter evaluated in userspace.
public struct FileSource: Sendable {
    private let source: any PacketSource
    /// Set only on the pcapng path; the pcap path filters via libpcap.
    private let userspaceFilter: BPFProgram?

    fileprivate init(source: any PacketSource, userspaceFilter: BPFProgram?) {
        self.source = source
        self.userspaceFilter = userspaceFilter
    }

    /// A single-pass async sequence of the file's (filtered) packets.
    public func packets() -> FilteredPackets {
        FilteredPackets(base: source.packets(), filter: userspaceFilter)
    }

    /// `PacketSequence` with an optional userspace BPF filter applied.
    public struct FilteredPackets: AsyncSequence, Sendable {
        public typealias Element = CapturedPacket
        let base: PacketSequence
        let filter: BPFProgram?

        public func makeAsyncIterator() -> AsyncIterator {
            AsyncIterator(base: base.makeAsyncIterator(), filter: filter)
        }

        public struct AsyncIterator: AsyncIteratorProtocol {
            var base: PacketSequence.AsyncIterator
            let filter: BPFProgram?

            public mutating func next() async throws -> CapturedPacket? {
                while let packet = try await base.next() {
                    if let filter, !filter.matches(packet) { continue }
                    return packet
                }
                return nil
            }
        }
    }
}

/// Opens a capture file for reading, optionally applying a BPF filter.
/// Classic pcap streams through libpcap as before; pcapng (and files
/// with non-Ethernet link types like Linux SLL) go through SwiftPacket's
/// pure-Swift reader with the filter evaluated in userspace.
///
/// Needs no special privileges.
public func openFileSource(path: String, filter: String?) throws -> FileSource {
    let url = URL(fileURLWithPath: path)

    // Classic pcap magic (either byte order, µs or ns timestamps) keeps
    // the streaming libpcap path; anything else is handed to the
    // pure-Swift reader, which knows pcapng.
    let handle = try FileHandle(forReadingFrom: url)
    let magicBytes = try handle.read(upToCount: 4) ?? Data()
    try handle.close()
    let magic = magicBytes.count == 4
        ? magicBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        : 0
    let classicMagics: Set<UInt32> = [
        0xA1B2_C3D4, 0xD4C3_B2A1,  // microsecond, LE/BE
        0xA1B2_3C4D, 0x4D3C_B2A1,  // nanosecond, LE/BE
    ]

    if classicMagics.contains(magic) {
        let reader = try PcapFileReader(path: path)
        if let filter {
            try reader.setFilter(filter)
        }
        return FileSource(source: reader, userspaceFilter: nil)
    }

    let reader = try CaptureFileReader(contentsOf: url)
    let program = try filter.map {
        try BPFProgram($0, linkType: reader.linkType)
    }
    return FileSource(source: reader, userspaceFilter: program)
}

/// Opens a live capture on the named interface, optionally applying a
/// kernel-side BPF filter.
///
/// Requires access to `/dev/bpf*` (run under sudo, or install a
/// ChmodBPF-style permission rule as Wireshark does).
public func openLiveSource(interface: String, filter: String?) throws -> LiveCapture {
    let capture = try LiveCapture(interface: interface)
    if let filter {
        try capture.setFilter(filter)
    }
    return capture
}

/// A capture-capable network interface.
public struct InterfaceInfo: Sendable {
    public let name: String

    public init(name: String) {
        self.name = name
    }
}

/// Enumerates capture-capable interfaces. Needs no privileges.
public func availableInterfaces() throws -> [InterfaceInfo] {
    try Devices.all().map { InterfaceInfo(name: $0.name) }
}

extension CapturedPacket {
    /// On-wire byte count of the captured packet.
    public var byteCount: Int {
        data.count
    }
}

// MARK: - IP defragmentation (Phase 23)

/// Wraps a packet source so fragmented IPv4/IPv6 datagrams arrive
/// reassembled: fragments are buffered (never delivered downstream) and
/// the completed datagram is delivered once, re-framed in a synthetic
/// Ethernet header. Defeats fragmentation evasion of content rules and
/// gives flows/conn/DNS whole datagrams to work with.
public func defragmented<Source: AsyncSequence & Sendable>(
    _ source: Source,
    registry: DecoderRegistry = .standard
) -> DefragmentingPackets<Source> where Source.Element == CapturedPacket {
    DefragmentingPackets(base: source, registry: registry, defragmenter: IPDefragmenter())
}

/// The async-sequence adapter behind `defragmented(_:)`.
public struct DefragmentingPackets<Base: AsyncSequence & Sendable>: AsyncSequence, Sendable
where Base.Element == CapturedPacket {
    public typealias Element = CapturedPacket

    let base: Base
    let registry: DecoderRegistry
    let defragmenter: IPDefragmenter

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(
            base: base.makeAsyncIterator(),
            registry: registry,
            defragmenter: defragmenter
        )
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        var base: Base.AsyncIterator
        let registry: DecoderRegistry
        let defragmenter: IPDefragmenter

        public mutating func next() async throws -> CapturedPacket? {
            while let captured = try await base.next() {
                // Fast path: an Ethernet IPv4 packet whose fragment
                // fields are zero (or an un-extended IPv6 header) can't
                // be a fragment — skip the decode and the actor hop.
                if Self.definitelyNotFragment(captured) {
                    return captured
                }

                let packet = captured.decoded(using: registry)
                switch await defragmenter.process(packet, using: registry) {
                case .passThrough:
                    return captured
                case .incomplete:
                    continue
                case .reassembled(let reassembled):
                    return Self.syntheticCapture(
                        of: reassembled,
                        timestamp: captured.info.timestamp
                    )
                }
            }
            return nil
        }

        /// A byte-level negative check for the common cases. `false`
        /// means "might be a fragment — decode and ask the defragmenter".
        static func definitelyNotFragment(_ captured: CapturedPacket) -> Bool {
            guard captured.linkType == .ethernet else { return false }
            let data = captured.data
            guard data.count >= 34 else { return true }  // too short for IP + fragment fields

            var offset = data.startIndex + 12
            var etherType = UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
            offset += 2
            if etherType == 0x8100, data.count >= 38 {  // single 802.1Q tag
                etherType = UInt16(data[offset + 2]) << 8 | UInt16(data[offset + 3])
                offset += 4
            }

            switch etherType {
            case 0x0800:  // IPv4: flags+offset at bytes 6–7 of the header
                let fragmentField = UInt16(data[offset + 6]) << 8 | UInt16(data[offset + 7])
                return fragmentField & 0x3FFF == 0  // no MF, no offset
            case 0x86DD:  // IPv6: a plain transport next-header means no fragment ext
                let nextHeader = data[offset + 6]
                return nextHeader == 6 || nextHeader == 17 || nextHeader == 58
            case 0x8100:  // nested VLAN tag — let the full decode decide
                return false
            default:
                return true  // not IP at all
            }
        }

        /// Re-frames a reassembled IP datagram as a captured Ethernet
        /// packet, so downstream consumers decode it like any other.
        /// The MAC addresses are zero — nothing downstream reads them.
        static func syntheticCapture(of packet: Packet, timestamp: Date) -> CapturedPacket {
            let isIPv6 = packet.layer(IPv6.self) != nil
            var frame = Data(count: 12)
            frame.append(isIPv6 ? 0x86 : 0x08)
            frame.append(isIPv6 ? 0xDD : 0x00)
            frame.append(packet.data)
            return CapturedPacket(
                data: frame,
                info: CaptureInfo(
                    timestamp: timestamp,
                    captureLength: frame.count,
                    originalLength: frame.count
                ),
                linkType: .ethernet
            )
        }
    }
}

// MARK: - Weird detection (Phase 29)

/// Detects per-packet protocol anomalies for `weird.log`: a decode
/// failure (malformed header) and a bad IPv4 header checksum. Returns an
/// empty array for a clean packet. Decodes once.
public func packetWeirds(
    from captured: CapturedPacket,
    registry: DecoderRegistry = .standard
) -> [WeirdRecord] {
    let packet = captured.decoded(using: registry)
    let ts = captured.info.timestamp.timeIntervalSince1970

    var source: String?
    var destination: String?
    if let ip = packet.layer(IPv4.self) {
        source = String(describing: ip.sourceAddress)
        destination = String(describing: ip.destinationAddress)
    } else if let ip = packet.layer(IPv6.self) {
        source = String(describing: ip.sourceAddress)
        destination = String(describing: ip.destinationAddress)
    }

    var weirds: [WeirdRecord] = []

    // A layer the decoder gave up on — a malformed or truncated header.
    if let failure = packet.decodeFailure {
        weirds.append(WeirdRecord(
            ts: ts, name: "decode_failure", addl: failure.reason,
            originatorAddress: source, responderAddress: destination
        ))
    }

    // IPv4 header checksum: summing a valid header (checksum included)
    // yields zero. (Reassembled datagrams are already re-checksummed by
    // the defragmenter, so they don't trip this.)
    if let ip = packet.layer(IPv4.self), internetChecksum(ip.layerContents) != 0 {
        weirds.append(WeirdRecord(
            ts: ts, name: "bad_IP_checksum",
            addl: String(format: "0x%04x", ip.headerChecksum),
            originatorAddress: source, responderAddress: destination
        ))
    }

    return weirds
}

// MARK: - Capture statistics (Phase 23)

/// End-of-capture kernel counters for a live capture, or nil when the
/// engine can't report them. `dropped` is the kernel buffer shortfall —
/// packets the capture never saw. Wraps `LiveCapture.statistics()`.
public struct CaptureLossReport: Sendable {
    public let received: UInt64
    public let dropped: UInt64
    public let interfaceDropped: UInt64

    /// Fraction of packets dropped, 0…1.
    public var dropRate: Double {
        let total = received + dropped
        return total == 0 ? 0 : Double(dropped) / Double(total)
    }

    public var summaryText: String {
        String(
            format: "capture: %llu received, %llu dropped (%.2f%%), %llu interface-dropped",
            received, dropped, dropRate * 100, interfaceDropped
        )
    }
}

/// Reads the kernel's capture counters from a live capture.
public func captureLossReport(for capture: LiveCapture) -> CaptureLossReport? {
    guard let stats = try? capture.statistics() else { return nil }
    return CaptureLossReport(
        received: stats.received,
        dropped: stats.dropped,
        interfaceDropped: stats.interfaceDropped
    )
}

// MARK: - Packet inspection (Phase 8)

/// Extracts the fields a detection rule matches against, or nil when
/// there's no IP layer. TCP, UDP, and ICMP are recognized by their
/// layers (`alert icmp` rules see type/code and the message payload);
/// everything else keeps its raw protocol number via
/// `Packet.ipProtocol`, so unrecognized transports never collapse to a
/// meaningless zero.
public func packetInspection(
    from captured: CapturedPacket,
    registry: DecoderRegistry = .standard
) -> PacketInspection? {
    let packet = captured.decoded(using: registry)

    let sourceAddress: String
    let destinationAddress: String
    let isIPv6: Bool
    var ipTTL: UInt8?
    if let ip = packet.layer(IPv4.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
        isIPv6 = false
        ipTTL = ip.ttl
    } else if let ip = packet.layer(IPv6.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
        isIPv6 = true
        ipTTL = ip.hopLimit
    } else {
        return nil
    }

    let transport: PacketInspection.Transport
    var sourcePort: UInt16?
    var destinationPort: UInt16?
    var payload = Data()
    var icmpType: UInt8?
    var icmpCode: UInt8?
    var tcpFlags: TCPFlags?
    if let tcp = packet.layer(TCP.self) {
        transport = .tcp
        sourcePort = tcp.sourcePort
        destinationPort = tcp.destinationPort
        payload = tcp.payload
        tcpFlags = makeTCPFlags(from: tcp)
    } else if let udp = packet.layer(UDP.self) {
        transport = .udp
        sourcePort = udp.sourcePort
        destinationPort = udp.destinationPort
        payload = udp.payload
    } else if let icmp = packet.layer(ICMPv4.self) {
        transport = .icmp
        icmpType = icmp.type
        icmpCode = icmp.code
        payload = icmp.payload
    } else if let icmp = packet.layer(ICMPv6.self) {
        transport = .icmp
        icmpType = icmp.type
        icmpCode = icmp.code
        payload = icmp.payload
    } else {
        transport = .other(packet.ipProtocol?.rawValue ?? 0)
    }

    return PacketInspection(
        sourceAddress: sourceAddress,
        destinationAddress: destinationAddress,
        sourceIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(sourceAddress),
        destinationIPv4: isIPv6 ? nil : PacketInspection.parseIPv4(destinationAddress),
        isIPv6: isIPv6,
        transport: transport,
        sourcePort: sourcePort,
        destinationPort: destinationPort,
        payload: payload,
        timestamp: captured.info.timestamp,
        byteCount: captured.byteCount,
        icmpType: icmpType,
        icmpCode: icmpCode,
        ipTTL: ipTTL,
        tcpFlags: tcpFlags
    )
}

/// Packs a decoded TCP layer's control bits into `TCPFlags`.
private func makeTCPFlags(from tcp: TCP) -> TCPFlags {
    var flags: TCPFlags = []
    if tcp.fin { flags.insert(.fin) }
    if tcp.syn { flags.insert(.syn) }
    if tcp.rst { flags.insert(.rst) }
    if tcp.psh { flags.insert(.psh) }
    if tcp.ack { flags.insert(.ack) }
    if tcp.urg { flags.insert(.urg) }
    if tcp.ece { flags.insert(.ece) }
    if tcp.cwr { flags.insert(.cwr) }
    return flags
}

// MARK: - Connection tracking (Phase 12)

/// Builds a `ConnectionPacket` from a captured packet, or nil for
/// non-IP traffic. Carries the endpoints, transport, on-wire and L4
/// payload sizes, and TCP flags needed to reconstruct connection state.
public func connectionPacket(
    from captured: CapturedPacket,
    registry: DecoderRegistry = .standard
) -> ConnectionPacket? {
    let packet = captured.decoded(using: registry)

    let sourceAddress: String
    let destinationAddress: String
    if let ip = packet.layer(IPv4.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
    } else if let ip = packet.layer(IPv6.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
    } else {
        return nil
    }

    let transport: String
    var sourcePort: UInt16 = 0
    var destinationPort: UInt16 = 0
    var payloadBytes = 0
    var syn = false, ack = false, fin = false, rst = false
    var icmpType: UInt8?
    var icmpCode: UInt8?
    if let tcp = packet.layer(TCP.self) {
        transport = "tcp"
        sourcePort = tcp.sourcePort
        destinationPort = tcp.destinationPort
        payloadBytes = tcp.payload.count
        syn = tcp.syn; ack = tcp.ack; fin = tcp.fin; rst = tcp.rst
    } else if let udp = packet.layer(UDP.self) {
        transport = "udp"
        sourcePort = udp.sourcePort
        destinationPort = udp.destinationPort
    } else if let icmp = packet.layer(ICMPv4.self) {
        transport = "icmp"
        icmpType = icmp.type
        icmpCode = icmp.code
        payloadBytes = icmp.payload.count
    } else if let icmp = packet.layer(ICMPv6.self) {
        transport = "icmp"
        icmpType = icmp.type
        icmpCode = icmp.code
        payloadBytes = icmp.payload.count
    } else {
        // Keep the raw protocol identity ("gre", "esp", "proto-253")
        // rather than collapsing everything into "other".
        transport = packet.ipProtocol.map { String(describing: $0).lowercased() } ?? "other"
    }

    // ICMP endpoints carry no ports; both directions of an exchange fold
    // into one connection keyed by addresses alone. Type/code travel
    // separately so the record can report them Zeek-style.
    let source = Endpoint(address: sourceAddress, port: sourcePort)
    let destination = Endpoint(address: destinationAddress, port: destinationPort)
    return ConnectionPacket(
        key: FlowKey(transport: transport, between: source, and: destination),
        source: source,
        destination: destination,
        transport: transport,
        ipBytes: captured.byteCount,
        payloadBytes: payloadBytes,
        syn: syn, ack: ack, fin: fin, rst: rst,
        timestamp: captured.info.timestamp,
        icmpType: icmpType,
        icmpCode: icmpCode
    )
}

// MARK: - DNS extraction (Phase 3)

/// The DNS facts SwiftBeat needs, decoupled from SwiftPacket's DNS
/// type so the transaction tracker never touches guessed APIs.
public struct DNSMessageView: Sendable {
    public let transactionID: UInt16
    public let isResponse: Bool
    /// "A example.com" — first question's type and name.
    public let questionSummary: String?
    /// The raw queried name ("example.com"), for the `dns.query`
    /// detection buffer — no qtype prefix.
    public let queryName: String?
    /// "NOERROR, 1 answer(s)" — responses only.
    public let responseSummary: String?
    /// True when a response's code indicates failure (non-NOERROR).
    public let isError: Bool
    /// Structured answer records — responses only.
    public let answers: [DNSAnswerInfo]

    public init(
        transactionID: UInt16,
        isResponse: Bool,
        questionSummary: String?,
        queryName: String? = nil,
        responseSummary: String?,
        isError: Bool,
        answers: [DNSAnswerInfo] = []
    ) {
        self.transactionID = transactionID
        self.isResponse = isResponse
        self.questionSummary = questionSummary
        self.queryName = queryName
        self.responseSummary = responseSummary
        self.isError = isError
        self.answers = answers
    }
}

/// Extracts DNS facts from a decoded packet, or nil when there's no
/// DNS layer. Type mnemonics ("A", "AAAA", RFC 3597 `TYPEn`), rcode
/// names ("NOERROR", "NXDOMAIN"), and rdata rendering (typed
/// A/AAAA/CNAME/TXT/MX/SRV/SOA decoding) all come from SwiftPacket.
func dnsMessageView(from packet: Packet) -> DNSMessageView? {
    guard let dns = packet.layer(DNS.self) else {
        return nil
    }

    let questionSummary = dns.questions.first.map { question in
        "\(question.typeName) \(question.name)"
    }
    let queryName = dns.questions.first?.name

    let isResponse = dns.isResponse
    var responseSummary: String?
    var isError = false
    var answers: [DNSAnswerInfo] = []
    if isResponse {
        responseSummary = "\(dns.responseCodeName), \(dns.answers.count) answer(s)"
        isError = dns.responseCode != 0
        answers = dns.answers.map {
            DNSAnswerInfo(
                name: $0.name,
                typeName: $0.typeName,
                rdata: $0.rdataDescription,
                ttl: $0.ttl
            )
        }
    }

    return DNSMessageView(
        transactionID: dns.id,
        isResponse: isResponse,
        questionSummary: questionSummary,
        queryName: queryName,
        responseSummary: responseSummary,
        isError: isError,
        answers: answers
    )
}

/// Builds a per-packet DNS "transaction" for detection: the queried
/// name and its buffers, for DNS query packets. Returns nil for non-DNS
/// packets, responses, or queries lacking a question. Content matching
/// on `dns.query` needs only the query name, so no request/response
/// correlation is required here.
public func dnsDetectionEvent(
    from captured: CapturedPacket,
    registry: DecoderRegistry = .standard
) -> TransactionEvent? {
    let packet = captured.decoded(using: registry)
    guard let dns = packet.layer(DNS.self), !dns.isResponse,
          let question = dns.questions.first else {
        return nil
    }

    let sourceAddress: String
    let destinationAddress: String
    if let ip = packet.layer(IPv4.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
    } else if let ip = packet.layer(IPv6.self) {
        sourceAddress = String(describing: ip.sourceAddress)
        destinationAddress = String(describing: ip.destinationAddress)
    } else {
        return nil
    }

    var sourcePort: UInt16 = 0
    var destinationPort: UInt16 = 0
    if let udp = packet.layer(UDP.self) {
        sourcePort = udp.sourcePort
        destinationPort = udp.destinationPort
    }

    return TransactionEvent(
        type: "dns",
        transport: "udp",
        client: Endpoint(address: sourceAddress, port: sourcePort),
        server: Endpoint(address: destinationAddress, port: destinationPort),
        startSeconds: 0,
        durationMilliseconds: nil,
        status: .ok,
        query: question.name,
        response: nil,
        bytesOut: captured.byteCount,
        bytesIn: 0,
        inspectionFields: [.dnsQuery: Array(question.name.utf8)]
    )
}

// The local QTYPE/RCODE name tables that used to live here are gone:
// SwiftPacket's `DNSQuestion.typeName`, `DNSResourceRecord.typeName`,
// and `DNS.responseCodeName` cover the full IANA registries (with
// RFC 3597 `TYPEn` fallback).
