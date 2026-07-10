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
