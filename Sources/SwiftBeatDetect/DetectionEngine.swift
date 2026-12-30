import Foundation
import SwiftBeatCore

/// Matches rules against packets and app-layer transactions, emitting
/// alerts.
///
/// A rule is routed by what it inspects:
/// - **Packet path** — `tcp`/`udp`/`icmp`/`ip` rules whose content (if
///   any) is on the raw payload. Header and payload content are checked
///   per packet, and TCP content also across packets by `StreamInspector`.
/// - **Transaction path** — `http`/`dns`/`tls` rules, or any rule with
///   content on an app-layer buffer (`http.uri`, `dns.query`, …).
///   Checked per completed transaction.
/// - **Deferred** — rules with an uninterpreted keyword (`pcre`,
///   `byte_test`, …), which would represent a constraint we'd be
///   ignoring, so they don't fire and risk a false positive.
///
/// Within each bucket a fast-pattern prefilter (`PrefilterIndex`, backed
/// by Aho–Corasick) narrows the rules fully evaluated for a given buffer.
/// `flow` direction is enforced: `to_server`/`to_client` against the
/// transaction's data direction (or the packet's matched orientation),
/// with `established` satisfied for completed transactions and
/// approximated as satisfied on the packet path.
public struct DetectionEngine: Sendable {
    public struct Stats: Sendable {
        public var totalRules = 0
        public var packetRules = 0
        public var transactionRules = 0
        /// Packet rules that also match content split across TCP segments.
        public var streamRules = 0
        public var deferredForKeyword = 0
        public var skippedProtocol = 0
        /// Rules across all buckets that carry a fast pattern (the rest
        /// are always-evaluated: header-only or negated-content-only).
        public var fastPatternRules = 0
    }

    private let matcher: HeaderMatcher
    private let tcpIndex: PrefilterIndex
    private let udpIndex: PrefilterIndex
    private let icmpIndex: PrefilterIndex
    private let ipIndex: PrefilterIndex
    private let transactionIndex: PrefilterIndex
    /// The `tcp` and `ip` rules that apply to a byte stream.
    let streamIndex: PrefilterIndex
    /// The loaded `dataset`/`datarep` files referenced by the rules.
    private let datasets: DatasetStore
    public let stats: Stats

    public init(rules: [Rule], variables: VariableTable = .standard) {
        self.matcher = HeaderMatcher(variables: variables)

        // Load every dataset/datarep file the rules reference, once each.
        var datasets = DatasetStore()
        for rule in rules {
            for command in rule.datasetCommands {
                datasets.loadSet(name: command.name, path: command.loadPath)
            }
            for command in rule.datarepCommands {
                datasets.loadRep(name: command.name, path: command.loadPath)
            }
        }
        self.datasets = datasets

        var tcp: [Rule] = [], tcpPCRE: [[CompiledPCRE]] = []
        var udp: [Rule] = [], udpPCRE: [[CompiledPCRE]] = []
        var icmp: [Rule] = [], icmpPCRE: [[CompiledPCRE]] = []
        var ip: [Rule] = [], ipPCRE: [[CompiledPCRE]] = []
        var transaction: [Rule] = [], transactionPCRE: [[CompiledPCRE]] = []
        var stream: [Rule] = [], streamPCRE: [[CompiledPCRE]] = []
        var stats = Stats()
        stats.totalRules = rules.count

        for rule in rules {
            // An uninterpreted keyword or unknown sticky buffer means an
            // unchecked constraint — defer rather than risk false positives.
            let hasUnsupported = rule.matchers.contains { matcher in
                if case .unsupported = matcher { return true }
                return false
            }
            if hasUnsupported || rule.hasUnknownBuffer {
                stats.deferredForKeyword += 1
                continue
            }

            // Compile pcre up front; a pattern that won't compile is a
            // constraint we can't enforce, so defer the whole rule.
            let compiled = rule.pcrePatterns.compactMap(CompiledPCRE.init)
            if compiled.count != rule.pcrePatterns.count {
                stats.deferredForKeyword += 1
                continue
            }

            // A rule can't be both packet-only (dsize/ttl/flags/itype/icode)
            // and app-layer: there's no packet on the transaction path.
            let appLayer = rule.referencesAppLayerBuffer || rule.header.proto.isApplicationLayer
            if appLayer && rule.hasPacketOnlyMatchers {
                stats.deferredForKeyword += 1
                continue
            }

            switch rule.header.proto {
            case .http, .dns, .tls:
                transaction.append(rule)
                transactionPCRE.append(compiled)
                stats.transactionRules += 1
            case .other:
                stats.skippedProtocol += 1
                continue
            case .tcp, .udp, .icmp, .ip:
                if appLayer {
                    transaction.append(rule)
                    transactionPCRE.append(compiled)
                    stats.transactionRules += 1
                } else {
                    stats.packetRules += 1
                    if rule.appliesToStream {
                        stream.append(rule)
                        streamPCRE.append(compiled)
                        stats.streamRules += 1
                    }
                    switch rule.header.proto {
                    case .tcp: tcp.append(rule); tcpPCRE.append(compiled)
                    case .udp: udp.append(rule); udpPCRE.append(compiled)
                    case .icmp: icmp.append(rule); icmpPCRE.append(compiled)
                    case .ip: ip.append(rule); ipPCRE.append(compiled)
                    default: break
                    }
                }
            }
        }

        let tcpIndex = PrefilterIndex(rules: tcp, compiledPCREs: tcpPCRE)
        let udpIndex = PrefilterIndex(rules: udp, compiledPCREs: udpPCRE)
        let icmpIndex = PrefilterIndex(rules: icmp, compiledPCREs: icmpPCRE)
        let ipIndex = PrefilterIndex(rules: ip, compiledPCREs: ipPCRE)
        let transactionIndex = PrefilterIndex(rules: transaction, compiledPCREs: transactionPCRE)

        stats.fastPatternRules =
            tcpIndex.fastPatternCount + udpIndex.fastPatternCount
            + icmpIndex.fastPatternCount + ipIndex.fastPatternCount
            + transactionIndex.fastPatternCount

        self.tcpIndex = tcpIndex
        self.udpIndex = udpIndex
        self.icmpIndex = icmpIndex
        self.ipIndex = ipIndex
        self.transactionIndex = transactionIndex
        self.streamIndex = PrefilterIndex(rules: stream, compiledPCREs: streamPCRE)
        self.stats = stats
    }

    // MARK: Packet path

    /// Inspects one packet: fast-pattern prefilter, header match, then
    /// full raw-payload content. Pass a `FlowbitStore` to enable
    /// `flowbits` rules (state on the packet's flow).
    public func inspect(_ packet: PacketInspection, flowbits: FlowbitStore? = nil) -> [Alert] {
        let payload = [UInt8](packet.payload)
        let provider: (BufferKind) -> [UInt8]? = { $0 == .payload ? payload : nil }
        let flowKey = flowbits.map { _ in FlowKey(packet: packet) }

        var alerts: [Alert] = []
        switch packet.transport {
        case .tcp: evaluatePacket(tcpIndex, packet, provider, flowbits, flowKey, into: &alerts)
        case .udp: evaluatePacket(udpIndex, packet, provider, flowbits, flowKey, into: &alerts)
        case .icmp: evaluatePacket(icmpIndex, packet, provider, flowbits, flowKey, into: &alerts)
        case .other: break
        }
        // `ip` rules apply regardless of transport.
        evaluatePacket(ipIndex, packet, provider, flowbits, flowKey, into: &alerts)
        return alerts
    }

    private func evaluatePacket(
        _ index: PrefilterIndex,
        _ packet: PacketInspection,
        _ provider: (BufferKind) -> [UInt8]?,
        _ flowbits: FlowbitStore?,
        _ flowKey: FlowKey?,
        into alerts: inout [Alert]
    ) {
        for i in index.candidateIndices(buffer: provider) {
            let rule = index.rules[i]
            guard let orientation = matcher.match(rule.header, packet) else { continue }
            if let flow = rule.flowSpec, !flowMatchesPacket(flow, orientation) { continue }
            if !icmpMatches(rule, packet) { continue }
            if !auxiliaryMatches(rule, packet: packet, buffer: provider) { continue }
            guard ContentEvaluator.matches(rule.contentMatches, buffer: provider) else { continue }
            guard pcreMatches(index.compiledPCREs[i], buffer: provider) else { continue }
            guard datasetMatches(rule, buffer: provider) else { continue }
            guard flowbitGatePasses(rule, key: flowKey, store: flowbits) else { continue }
            // The rule fully matched: apply its bit changes, then alert
            // unless it asked to stay silent (`noalert`).
            applyFlowbits(rule, key: flowKey, store: flowbits)
            if rule.flowbitNoAlert { continue }
            alerts.append(makeAlert(rule, packet))
        }
    }

    // MARK: Stream path

    /// Matches content that is split across TCP segments, for one capture.
    public func makeStreamInspector() -> StreamInspector { StreamInspector(engine: self) }

    enum StreamOutcome {
        case report(Alert)
        /// Matched, but the rule asked for no alert.
        case silent
    }

    /// Whether the content of a stream rule is in `bytes`. A rule that counts
    /// from the start of the stream needs bytes that begin there.
    func streamRule(_ index: Int, matches bytes: [UInt8], startsStream: Bool) -> Bool {
        let rule = streamIndex.rules[index]
        guard startsStream || !rule.isAnchoredToStart else { return false }
        let provider: (BufferKind) -> [UInt8]? = { $0 == .payload ? bytes : nil }
        return ContentEvaluator.matches(rule.contentMatches, buffer: provider)
            && pcreMatches(streamIndex.compiledPCREs[index], buffer: provider)
    }

    /// Checks everything except content, and applies the rule's flowbits.
    func streamAlert(
        _ index: Int, _ packet: PacketInspection, flowbits: FlowbitStore?
    ) -> StreamOutcome? {
        let rule = streamIndex.rules[index]
        guard let orientation = matcher.match(rule.header, packet) else { return nil }
        if let flow = rule.flowSpec, !flowMatchesPacket(flow, orientation) { return nil }
        let key = flowbits.map { _ in FlowKey(packet: packet) }
        guard flowbitGatePasses(rule, key: key, store: flowbits) else { return nil }
        applyFlowbits(rule, key: key, store: flowbits)
        return rule.flowbitNoAlert ? .silent : .report(makeAlert(rule, packet))
    }

    // MARK: Flowbits (cross-rule state)

    /// Whether the rule's `flowbits`/`flowint` gates hold for the flow.
    /// An absent bit satisfies `isnotset` and fails `isset`; an absent
    /// counter reads as 0. A nil store behaves as "no state set".
    private func flowbitGatePasses(_ rule: Rule, key: FlowKey?, store: FlowbitStore?) -> Bool {
        for command in rule.flowbitCommands {
            switch command {
            case .isset(let name):
                guard let key, store?.isSet(key, name) == true else { return false }
            case .isnotset(let name):
                if let key, store?.isSet(key, name) == true { return false }
            default:
                break
            }
        }
        for command in rule.flowintCommands where command.isGate {
            let current = (key.flatMap { store?.flowint($0, command.name) })
            switch command.op {
            case .isset:
                guard current != nil else { return false }
            case .notset:
                if current != nil { return false }
            case .eq, .ne, .lt, .le, .gt, .ge:
                let value = current ?? 0
                let holds: Bool
                switch command.op {
                case .eq: holds = value == command.value
                case .ne: holds = value != command.value
                case .lt: holds = value < command.value
                case .le: holds = value <= command.value
                case .gt: holds = value > command.value
                case .ge: holds = value >= command.value
                default: holds = false
                }
                if !holds { return false }
            default:
                break
            }
        }
        return true
    }

    /// Applies the rule's mutating `flowbits`/`flowint` operations.
    private func applyFlowbits(_ rule: Rule, key: FlowKey?, store: FlowbitStore?) {
        guard let store, let key else { return }
        for command in rule.flowbitCommands {
            switch command {
            case .set(let name): store.set(key, name)
            case .unset(let name): store.unset(key, name)
            case .toggle(let name): store.toggle(key, name)
            default: break
            }
        }
        for command in rule.flowintCommands where !command.isGate {
            let current = store.flowint(key, command.name) ?? 0
            switch command.op {
            case .assign: store.setFlowint(key, command.name, command.value)
            case .add: store.setFlowint(key, command.name, current + command.value)
            case .subtract: store.setFlowint(key, command.name, current - command.value)
            default: break
            }
        }
    }

    /// `itype`/`icode` tests. A rule carrying them requires an ICMP
    /// packet with that field; rules without them constrain nothing.
    private func icmpMatches(_ rule: Rule, _ packet: PacketInspection) -> Bool {
        if let test = rule.icmpTypeTest {
            guard let type = packet.icmpType, test.matches(Int(type)) else { return false }
        }
        if let test = rule.icmpCodeTest {
            guard let code = packet.icmpCode, test.matches(Int(code)) else { return false }
        }
        return true
    }

    /// Non-content keyword tests: `dsize`/`ttl`/`flags` (packet only)
    /// and `urilen`-style buffer length. Each is a required constraint,
    /// so any failure rejects the rule.
    private func auxiliaryMatches(
        _ rule: Rule,
        packet: PacketInspection?,
        buffer provider: (BufferKind) -> [UInt8]?
    ) -> Bool {
        for matcher in rule.matchers {
            switch matcher {
            case .dsize(let test):
                guard let packet, test.matches(packet.payload.count) else { return false }
            case .ipTTL(let test):
                guard let packet, let ttl = packet.ipTTL, test.matches(Int(ttl)) else { return false }
            case .tcpFlags(let spec):
                guard let packet, let flags = packet.tcpFlags, spec.matches(flags) else { return false }
            case .bufferLength(let kind, let test):
                guard let bytes = provider(kind), test.matches(bytes.count) else { return false }
            default:
                break
            }
        }
        return true
    }

    /// Every `pcre` on the rule must match (or, if negated, not match).
    private func pcreMatches(_ patterns: [CompiledPCRE], buffer provider: (BufferKind) -> [UInt8]?) -> Bool {
        patterns.allSatisfy { $0.matches(buffer: provider) }
    }

    /// `dataset`/`datarep` gates: the buffer's value must be (or not be)
    /// a set member, or hold a reputation matching the comparison. An
    /// absent buffer means "not a member" (so `isset` fails, `isnotset`
    /// passes).
    private func datasetMatches(_ rule: Rule, buffer provider: (BufferKind) -> [UInt8]?) -> Bool {
        for command in rule.datasetCommands {
            let present = provider(command.buffer).map { datasets.contains(command.name, $0) } ?? false
            switch command.command {
            case .isset: if !present { return false }
            case .isnotset: if present { return false }
            }
        }
        for command in rule.datarepCommands {
            guard let bytes = provider(command.buffer),
                  let reputation = datasets.reputation(command.name, bytes),
                  command.compare(reputation)
            else { return false }
        }
        return true
    }

    /// Flow on the stateless packet path: direction is enforced via the
    /// orientation the header matched; `established`/`stateless` are
    /// treated as satisfied (a payload-bearing packet is effectively
    /// established, and that is when content rules match anyway).
    private func flowMatchesPacket(_ flow: FlowSpec, _ orientation: HeaderMatcher.Orientation) -> Bool {
        if flow.toServer && orientation != .forward { return false }
        if flow.toClient && orientation != .reversed { return false }
        return true
    }

    // MARK: Transaction path

    /// Inspects one completed app-layer transaction: fast-pattern
    /// prefilter, header match, then content against its buffers. Pass a
    /// `FlowbitStore` to enable `flowbits` rules (state on the
    /// transaction's flow).
    public func inspect(
        _ transaction: InspectableTransaction,
        at timestamp: Date,
        flowbits: FlowbitStore? = nil
    ) -> [Alert] {
        guard !transactionIndex.rules.isEmpty else { return [] }
        let provider: (BufferKind) -> [UInt8]? = { transaction.buffers[$0] }
        let flowKey = flowbits.map { _ in FlowKey(transaction: transaction) }

        var alerts: [Alert] = []
        for i in transactionIndex.candidateIndices(buffer: provider) {
            let rule = transactionIndex.rules[i]
            guard matcher.matchesTransaction(rule.header, transaction) else { continue }
            if let flow = rule.flowSpec, !flowMatchesTransaction(flow, transaction) { continue }
            if !auxiliaryMatches(rule, packet: nil, buffer: provider) { continue }
            guard ContentEvaluator.matches(rule.contentMatches, buffer: provider) else { continue }
            guard pcreMatches(transactionIndex.compiledPCREs[i], buffer: provider) else { continue }
            guard datasetMatches(rule, buffer: provider) else { continue }
            guard flowbitGatePasses(rule, key: flowKey, store: flowbits) else { continue }
            applyFlowbits(rule, key: flowKey, store: flowbits)
            if rule.flowbitNoAlert { continue }
            alerts.append(makeTransactionAlert(rule, transaction, at: timestamp))
        }
        return alerts
    }

    /// Flow on the transaction path: a completed transaction is
    /// request-oriented (`toServer` reflects its data direction) and, by
    /// definition, established.
    private func flowMatchesTransaction(_ flow: FlowSpec, _ tx: InspectableTransaction) -> Bool {
        if flow.toServer && !tx.toServer { return false }
        if flow.toClient && tx.toServer { return false }
        return true
    }

    // MARK: Alert construction

    private func makeAlert(_ rule: Rule, _ packet: PacketInspection) -> Alert {
        Alert(
            sid: rule.meta.sid,
            rev: rule.meta.rev,
            action: rule.header.action.rawValue,
            message: rule.meta.message,
            classtype: rule.meta.classtype,
            priority: rule.meta.priority,
            proto: packet.transport.name,
            sourceAddress: packet.sourceAddress,
            sourcePort: packet.sourcePort,
            destinationAddress: packet.destinationAddress,
            destinationPort: packet.destinationPort,
            timestampSeconds: packet.timestamp.timeIntervalSince1970
        )
    }

    private func makeTransactionAlert(
        _ rule: Rule, _ tx: InspectableTransaction, at timestamp: Date
    ) -> Alert {
        Alert(
            sid: rule.meta.sid,
            rev: rule.meta.rev,
            action: rule.header.action.rawValue,
            message: rule.meta.message,
            classtype: rule.meta.classtype,
            priority: rule.meta.priority,
            proto: tx.proto.name,
            sourceAddress: tx.clientAddress,
            sourcePort: tx.clientPort,
            destinationAddress: tx.serverAddress,
            destinationPort: tx.serverPort,
            timestampSeconds: timestamp.timeIntervalSince1970, transport: tx.transport
        )
    }
}
