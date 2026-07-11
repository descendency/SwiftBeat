import Foundation
import SwiftFlow
import SwiftPacket

// ─────────────────────────────────────────────────────────────────────
// Capture bridge — now SwiftFlow's. SwiftFlow absorbed SwiftBeat's
// SwiftPacket seam verbatim (file/live sources, IP defragmentation,
// capture-loss counters), so this file just forwards to it under the
// names the CLI and tests already use. The one piece SwiftFlow has no
// seam for — interface enumeration — still calls SwiftPacket directly,
// keeping this the ONLY file that touches SwiftPacket capture APIs.
// ─────────────────────────────────────────────────────────────────────

/// A capture-file source: classic pcap via libpcap (streaming, with
/// kernel-compiled filters) or pcapng via SwiftPacket's pure-Swift
/// reader, with the filter evaluated in userspace.
public typealias FileSource = SwiftFlow.FileSource

/// End-of-capture kernel counters for a live capture. `dropped` is the
/// kernel buffer shortfall — packets the capture never saw.
public typealias CaptureLossReport = SwiftFlow.CaptureLossReport

/// Opens a capture file for reading, optionally applying a BPF filter.
/// Needs no special privileges.
public func openFileSource(path: String, filter: String?) throws -> FileSource {
    try SwiftFlow.openFileSource(path: path, filter: filter)
}

/// Opens a live capture on the named interface, optionally applying a
/// kernel-side BPF filter.
///
/// Requires access to `/dev/bpf*` (run under sudo, or install a
/// ChmodBPF-style permission rule as Wireshark does).
public func openLiveSource(interface: String, filter: String?) throws -> LiveCapture {
    try SwiftFlow.openLiveSource(interface: interface, filter: filter)
}

/// Reads the kernel's capture counters from a live capture, or nil when
/// the engine can't report them.
public func captureLossReport(for capture: LiveCapture) -> CaptureLossReport? {
    SwiftFlow.captureLossReport(for: capture)
}

/// Wraps a packet source so fragmented IPv4/IPv6 datagrams arrive
/// reassembled: fragments are buffered (never delivered downstream) and
/// the completed datagram is delivered once. Non-fragments pass through
/// byte-identical. Defeats fragmentation evasion of content rules and
/// gives flows/conn/DNS whole datagrams to work with.
public func defragmented<Source: AsyncSequence & Sendable>(
    _ source: Source,
    registry: DecoderRegistry = .standard
) -> SwiftFlow.DefragmentedPackets<Source> where Source.Element == CapturedPacket {
    source.defragmented(registry: registry)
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
