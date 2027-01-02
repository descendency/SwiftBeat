import Foundation
import SwiftBeatCore

/// Matches rules against packets and app-layer transactions, emitting
/// alerts.
///
/// A rule is routed by what it inspects:
/// - **Packet path** — `tcp`/`udp`/`icmp`/`ip` rules whose content (if
///   any) is on the raw payload. Header and payload content are checked
///   per packet, and TCP content also across packets by `StreamInspector`.
/// - **Transaction path** — rules for an application protocol, or any rule
///   with content on an app-layer buffer (`http.uri`, `dns.query`, …).
///   Checked per completed transaction. A rule for an application protocol
///   with content on the raw payload is on the packet path instead, and
///   waits until a transaction shows that the connection has that protocol.
/// - **Deferred** — rules with an uninterpreted keyword (`pcre`,
///   `byte_test`, …), which would represent a constraint we'd be
///   ignoring, so they don't fire and risk a false positive.
///
/// `pass` rules come first and never alert. They suppress the alerts of the
/// packet, or of the whole connection (`Rule.passesWholeFlow`), which needs a
/// `FlowbitStore`.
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
        /// Rules for protocols that SwiftBeat does not recognize.
        public var skippedProtocol = 0
        /// Rules that cannot match, for one of the two reasons above.
        public var inactiveRules: Int { deferredForKeyword + skippedProtocol }
        /// The `pass` rules among those that are active.
        public var passRules = 0
        /// Rules across all buckets that carry a fast pattern (the rest
        /// are always-evaluated: header-only or negated-content-only).
        public var fastPatternRules = 0
    }

    private let matcher: HeaderMatcher
    /// The rules of each path. Those of `pass` are apart, since they go first.
    private let passing: Buckets
    private let reporting: Buckets
    /// Some rules on the packet path need to know the application protocol.
    private let needsProtocol: Bool
    /// The rules that apply to a byte stream, `pass` rules first.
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

        var passing = Collected(), reporting = Collected(), passingStream = Collected(), stream = Collected()
        var needsProtocol = false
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

            guard rule.header.proto.isSupported else {
                stats.skippedProtocol += 1
                continue
            }
            // No path has both the bytes of packets and the fields of a protocol.
            if rule.referencesAppLayerBuffer && rule.inspectsPayload {
                stats.deferredForKeyword += 1
                continue
            }

            let isPass = rule.header.action == .pass
            if isPass { stats.passRules += 1 }
            func add(to path: WritableKeyPath<Collected, [CompiledRule]>) {
                if isPass {
                    passing[keyPath: path].append((rule, compiled))
                } else {
                    reporting[keyPath: path].append((rule, compiled))
                }
            }
            if appLayer && !rule.inspectsPayload {
                add(to: \.transaction)
                stats.transactionRules += 1
                continue
            }
            stats.packetRules += 1
            if rule.appliesToStream {
                if isPass { passingStream.tcp.append((rule, compiled)) } else { stream.tcp.append((rule, compiled)) }
                stats.streamRules += 1
            }
            switch rule.header.proto {
            case .tcp: add(to: \.tcp)
            case .udp: add(to: \.udp)
            case .icmp: add(to: \.icmp)
            case .ip: add(to: \.ip)
            case .http, .dns, .tls, .other:
                needsProtocol = true
                add(to: \.tcp)
                add(to: \.udp)
            }
        }

        self.passing = Buckets(passing)
        self.reporting = Buckets(reporting)
        self.needsProtocol = needsProtocol
        stats.fastPatternRules = self.passing.fastPatternCount + self.reporting.fastPatternCount
        self.streamIndex = PrefilterIndex(passingStream.tcp + stream.tcp)
        self.stats = stats
    }

    private typealias CompiledRule = (rule: Rule, pcre: [CompiledPCRE])

    private struct Collected {
        var tcp: [CompiledRule] = [], udp: [CompiledRule] = [], icmp: [CompiledRule] = [], ip: [CompiledRule] = []
        var transaction: [CompiledRule] = []
    }

    private struct Buckets: Sendable {
        let tcp, udp, icmp, ip, transaction: PrefilterIndex

        init(_ rules: Collected) {
            tcp = PrefilterIndex(rules.tcp)
            udp = PrefilterIndex(rules.udp)
            icmp = PrefilterIndex(rules.icmp)
            ip = PrefilterIndex(rules.ip)
            transaction = PrefilterIndex(rules.transaction)
        }

        /// The rules with a fast pattern. Those for an application protocol
        /// are in two buckets and count once.
        var fastPatternCount: Int {
            tcp.fastPatternCount + icmp.fastPatternCount + ip.fastPatternCount + transaction.fastPatternCount
                + udp.fastPatternCount(where: { !$0.header.proto.isApplicationLayer })
        }

        func index(for transport: PacketInspection.Transport) -> PrefilterIndex? {
            switch transport {
            case .tcp: tcp
            case .udp: udp
            case .icmp: icmp
            case .other: nil
            }
        }
    }

    // MARK: Packet path

    /// Inspects one packet: fast-pattern prefilter, header match, then
    /// full raw-payload content. Pass a `FlowbitStore` to enable
    /// `flowbits` rules (state on the packet's flow).
    public func inspect(_ packet: PacketInspection, flowbits: FlowbitStore? = nil) -> [Alert] {
        let payload = [UInt8](packet.payload)
        let provider: (BufferKind) -> [UInt8]? = { $0 == .payload ? payload : nil }
        let flowKey = flowbits.map { _ in FlowKey(packet: packet) }

        if stats.passRules > 0 {
            if let flowbits, let flowKey, flowbits.state(flowKey)?.isPassed == true { return [] }
            let passed = matches(in: passing, packet, provider, flowbits, flowKey)
            if let flowbits, let flowKey {
                if passed.contains(where: { $0.passesWholeFlow(transport: packet.transport) }) {
                    flowbits.passFlow(flowKey)
                } else if !packet.payload.isEmpty {
                    flowbits.notePacket(from: packet.sender, passed: !passed.isEmpty, in: flowKey)
                }
            }
            guard passed.isEmpty else { return [] }
        }
        return matches(in: reporting, packet, provider, flowbits, flowKey)
            .filter { !$0.flowbitNoAlert }
            .map { makeAlert($0, packet) }
    }

    /// The rules that match a packet completely. Their flowbits are applied.
    private func matches(
        in buckets: Buckets,
        _ packet: PacketInspection,
        _ provider: (BufferKind) -> [UInt8]?,
        _ flowbits: FlowbitStore?,
        _ flowKey: FlowKey?
    ) -> [Rule] {
        var found: [Rule] = []
        if let index = buckets.index(for: packet.transport) {
            evaluatePacket(index, packet, provider, flowbits, flowKey, into: &found)
        }
        // `ip` rules apply regardless of transport.
        evaluatePacket(buckets.ip, packet, provider, flowbits, flowKey, into: &found)
        return found
    }

    private func evaluatePacket(
        _ index: PrefilterIndex,
        _ packet: PacketInspection,
        _ provider: (BufferKind) -> [UInt8]?,
        _ flowbits: FlowbitStore?,
        _ flowKey: FlowKey?,
        into found: inout [Rule]
    ) {
        for i in index.candidateIndices(buffer: provider) {
            let rule = index.rules[i]
            guard let orientation = matcher.match(rule.header, packet, assumingProtocol: true) else { continue }
            if let flow = rule.flowSpec, !flowMatchesPacket(flow, packet, orientation) { continue }
            if !icmpMatches(rule, packet) { continue }
            if !auxiliaryMatches(rule, packet: packet, buffer: provider) { continue }
            guard ContentEvaluator.matches(rule.contentMatches, buffer: provider) else { continue }
            guard pcreMatches(index.compiledPCREs[i], buffer: provider) else { continue }
            guard datasetMatches(rule, buffer: provider) else { continue }
            guard protocolIsKnown(rule, packet, flowKey, flowbits) else { continue }
            guard flowbitGatePasses(rule, key: flowKey, store: flowbits) else { continue }
            applyFlowbits(rule, key: flowKey, store: flowbits)
            found.append(rule)
        }
    }

    /// Whether the connection has the application protocol of a rule whose
    /// content matched. If nothing has shown the protocol yet, the match waits
    /// for it.
    private func protocolIsKnown(
        _ rule: Rule, _ packet: PacketInspection, _ key: FlowKey?, _ store: FlowbitStore?
    ) -> Bool {
        guard rule.header.proto.isApplicationLayer else { return true }
        guard let key, let store else { return false }
        if store.state(key)?.protocols.contains(rule.header.proto) == true { return true }
        store.hold(.init(rule: rule, alert: makeAlert(rule, packet)), in: key)
        return false
    }

    // MARK: Stream path

    /// Matches content that is split across TCP segments, for one capture.
    public func makeStreamInspector() -> StreamInspector { StreamInspector(engine: self) }

    enum StreamOutcome {
        case report(Alert)
        /// Matched, but the rule asked for no alert.
        case silent
        /// A `pass` rule matched, so nothing else of the connection counts.
        case passed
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

    /// Whether a `pass` rule covers what `packet` adds to a stream.
    func isPassed(_ packet: PacketInspection, _ flowbits: FlowbitStore?) -> Bool {
        guard stats.passRules > 0, let state = flowbits?.state(FlowKey(packet: packet)) else { return false }
        return state.isPassed || state.passedSenders.contains(packet.sender)
    }

    /// Checks everything except content, and applies the rule's flowbits.
    func streamAlert(
        _ index: Int, _ packet: PacketInspection, flowbits: FlowbitStore?
    ) -> StreamOutcome? {
        let rule = streamIndex.rules[index]
        guard let orientation = matcher.match(rule.header, packet, assumingProtocol: true) else { return nil }
        if let flow = rule.flowSpec, !flowMatchesPacket(flow, packet, orientation) { return nil }
        let key = flowbits.map { _ in FlowKey(packet: packet) }
        guard protocolIsKnown(rule, packet, key, flowbits) else { return nil }
        guard flowbitGatePasses(rule, key: key, store: flowbits) else { return nil }
        applyFlowbits(rule, key: key, store: flowbits)
        if rule.header.action == .pass {
            if let key { flowbits?.passFlow(key) }
            return .passed
        }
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

    /// Flow on the packet path. Which side of the connection sent the packet
    /// decides about the direction. If that is unknown, the orientation in
    /// which the header matched stands in for it. `established`/`stateless`
    /// are treated as satisfied (a payload-bearing packet is effectively
    /// established, and that is when content rules match anyway).
    private func flowMatchesPacket(
        _ flow: FlowSpec, _ packet: PacketInspection, _ orientation: HeaderMatcher.Orientation
    ) -> Bool {
        let isToServer = packet.isFromClient ?? (orientation == .forward)
        if flow.toServer && !isToServer { return false }
        if flow.toClient && isToServer { return false }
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
        let key = flowbits.map { _ in FlowKey(transaction: transaction) }
        let passes = stats.passRules > 0
        func isPassed() -> Bool {
            guard passes, let key else { return false }
            return flowbits?.state(key)?.isPassed == true
        }
        var alerts: [Alert] = []
        if needsProtocol, let flowbits, let key, !isPassed() {
            alerts = release(flowbits.identify(key, as: transaction.proto), key, flowbits)
        }
        if isPassed() { return [] }
        if passes, !matches(in: passing.transaction, transaction, key, flowbits).isEmpty {
            if let key { flowbits?.passFlow(key) }
            return []
        }
        for (rule, source) in matches(in: reporting.transaction, transaction, key, flowbits) where !rule.flowbitNoAlert {
            if passes, let key, flowbits?.state(key)?.passedSenders.contains(source.sender) == true { continue }
            alerts.append(makeTransactionAlert(rule, source, at: timestamp))
        }
        return alerts
    }

    /// Reports the matches that waited for the protocol of their connection.
    private func release(_ held: [FlowbitStore.HeldMatch], _ key: FlowKey, _ flowbits: FlowbitStore) -> [Alert] {
        var alerts: [Alert] = []
        let passes = held.filter { $0.rule.header.action == .pass }
        let others = held.filter { $0.rule.header.action != .pass }
        for match in passes + others where flowbitGatePasses(match.rule, key: key, store: flowbits) {
            applyFlowbits(match.rule, key: key, store: flowbits)
            if match.rule.header.action == .pass {
                flowbits.passFlow(key)
                return []
            }
            if !match.rule.flowbitNoAlert { alerts.append(match.alert) }
        }
        return alerts
    }

    /// The rules that match a transaction, each with the side of it that
    /// matched. Their flowbits are applied.
    private func matches(
        in index: PrefilterIndex, _ transaction: InspectableTransaction, _ key: FlowKey?, _ flowbits: FlowbitStore?
    ) -> [(rule: Rule, side: InspectableTransaction)] {
        guard !index.rules.isEmpty else { return [] }
        var found: [(rule: Rule, side: InspectableTransaction)] = []
        var matched: Set<Int> = []
        for side in [transaction, transaction.reply].compactMap({ $0 }) {
            let isReply = side.toServer != transaction.toServer
            let provider: (BufferKind) -> [UInt8]? = { side.buffers[$0] }
            for i in index.candidateIndices(buffer: provider) where !matched.contains(i) {
                let rule = index.rules[i]
                // The first side has the fields of both, so only rules that ask
                // for the server need the second. In SSH both have the same fields.
                if isReply, rule.flowSpec?.toClient != true, transaction.proto != .other("ssh") { continue }
                guard matcher.matchesTransaction(rule.header, side) else { continue }
                if let flow = rule.flowSpec, !flowMatchesTransaction(flow, side) { continue }
                if !auxiliaryMatches(rule, packet: nil, buffer: provider) { continue }
                guard ContentEvaluator.matches(rule.contentMatches, buffer: provider) else { continue }
                guard pcreMatches(index.compiledPCREs[i], buffer: provider) else { continue }
                guard datasetMatches(rule, buffer: provider) else { continue }
                guard flowbitGatePasses(rule, key: key, store: flowbits) else { continue }
                // A connection can have thousands of commands, and a rule that
                // names only the protocol is about the connection.
                if case .other = rule.header.proto, rule.hasOnlyHeader, let key, let flowbits,
                    !flowbits.reportOnce(rule.meta.sid, in: key)
                {
                    continue
                }
                applyFlowbits(rule, key: key, store: flowbits)
                matched.insert(i)
                found.append((rule, side))
            }
        }
        return found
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

extension PacketInspection {
    var sender: Endpoint { Endpoint(address: sourceAddress, port: sourcePort ?? 0) }
}

extension InspectableTransaction {
    var sender: Endpoint { Endpoint(address: clientAddress, port: clientPort ?? 0) }
}
