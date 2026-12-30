import Foundation

/// A build-once Aho–Corasick automaton that matches many byte patterns
/// against a buffer in a single pass, reporting which pattern IDs occur.
///
/// It backs the fast-pattern prefilter: the engine builds one of these
/// over rules' fast patterns and, for a given buffer, learns which rules
/// could possibly match — so only those get fully evaluated.
///
/// Matching is ASCII case-insensitive: patterns and input are folded to
/// lowercase. That is deliberate. As a prefilter it may only ever
/// *over*-select; the full content check re-verifies case, depth,
/// offset, and ordering, so a case-insensitive prefilter never drops a
/// rule that would have matched.
///
/// States are numbered breadth first. The ones near the root, where a scan
/// spends most of its time, have a complete row in a table. With very many
/// patterns the deeper ones keep only their own edges and a failure link, which
/// bounds the size of the table.
struct MultiPatternMatcher: Sendable {
    /// Where a scan stands. Pass it on to continue in the next piece of a stream.
    typealias State = Int32
    static let start: State = 0

    /// Entries in the table: 16 MiB.
    static let tableLimit = 1 << 22

    /// Maps each byte to its column. Bytes in no pattern share column 0.
    private let columns: [UInt8]
    private let columnCount: Int
    /// Rows of next states for the first `rowCount` states.
    private let table: [State]
    private let rowCount: Int
    /// Edges of every state, as ranges of `edgeColumns` and `edgeTargets`.
    private let edgeStarts: [Int32]
    private let edgeColumns: [UInt8]
    private let edgeTargets: [State]
    private let fail: [State]
    private let hasOutput: [Bool]
    private let outputs: [[Int]]
    /// True when no pattern was added; such an automaton matches nothing.
    let isEmpty: Bool

    init(patterns: [(bytes: [UInt8], id: Int)], tableLimit: Int = Self.tableLimit) {
        var columns = [UInt8](repeating: 0, count: 256)
        var columnCount = 1
        for (bytes, _) in patterns {
            for raw in bytes where columns[Int(Self.fold(raw))] == 0 {
                // Folding leaves at most 230 distinct bytes, so this fits.
                columns[Int(Self.fold(raw))] = UInt8(columnCount)
                columnCount += 1
            }
        }
        for byte in UInt8.min...UInt8.max { columns[Int(byte)] = columns[Int(Self.fold(byte))] }

        // Trie construction over columns.
        var children: [[UInt8: Int]] = [[:]]  // node 0 is the root
        var found: [[Int]] = [[]]
        for (bytes, id) in patterns where !bytes.isEmpty {
            var node = 0
            for raw in bytes {
                let column = columns[Int(raw)]
                if let next = children[node][column] {
                    node = next
                } else {
                    children.append([:])
                    found.append([])
                    children[node][column] = children.count - 1
                    node = children.count - 1
                }
            }
            found[node].append(id)
        }

        // Renumber breadth first. A failure link then leads to a lower number.
        var order = [0]
        order.reserveCapacity(children.count)
        var edgeStarts: [Int32] = [0]
        var edgeColumns: [UInt8] = []
        var edgeTargets: [State] = []
        var head = 0
        while head < order.count {
            for (column, child) in children[order[head]].sorted(by: { $0.key < $1.key }) {
                edgeColumns.append(column)
                edgeTargets.append(State(order.count))
                order.append(child)
            }
            edgeStarts.append(Int32(edgeColumns.count))
            head += 1
        }

        let rowCount = min(order.count, max(1, tableLimit / columnCount))
        var table = [State](repeating: 0, count: rowCount * columnCount)
        var fail = [State](repeating: 0, count: order.count)
        var outputs = order.map { found[$0] }

        func next(_ from: State, _ column: UInt8) -> State {
            var state = Int(from)
            while state >= rowCount {
                for edge in Int(edgeStarts[state])..<Int(edgeStarts[state + 1])
                where edgeColumns[edge] == column { return edgeTargets[edge] }
                state = Int(fail[state])
            }
            return table[state * columnCount + Int(column)]
        }
        for state in order.indices {
            let link = Int(fail[state])
            if state != 0 {
                if !outputs[link].isEmpty {
                    var seen = Set(outputs[state])
                    outputs[state] += outputs[link].filter { seen.insert($0).inserted }
                }
                if state < rowCount {
                    for column in 0..<columnCount {
                        table[state * columnCount + column] = table[link * columnCount + column]
                    }
                }
            }
            for edge in Int(edgeStarts[state])..<Int(edgeStarts[state + 1]) {
                let column = edgeColumns[edge]
                if state != 0 { fail[Int(edgeTargets[edge])] = next(State(link), column) }
                if state < rowCount {
                    table[state * columnCount + Int(column)] = edgeTargets[edge]
                }
            }
        }

        self.columns = columns
        self.columnCount = columnCount
        self.table = table
        self.rowCount = rowCount
        self.edgeStarts = edgeStarts
        self.edgeColumns = edgeColumns
        self.edgeTargets = edgeTargets
        self.fail = fail
        self.outputs = outputs
        hasOutput = outputs.map { !$0.isEmpty }
        isEmpty = order.count == 1
    }

    /// Continues a scan from `state`. Calls `found` with the IDs of the patterns
    /// that end at each position, and the number of bytes scanned until then.
    func scan(_ haystack: [UInt8], from state: inout State, found: ([Int], Int) -> Void) {
        guard !isEmpty else { return }
        var current = Int(state)
        columns.withUnsafeBufferPointer { columns in
            table.withUnsafeBufferPointer { table in
                hasOutput.withUnsafeBufferPointer { hasOutput in
                    for index in haystack.indices {
                        let column = columns[Int(haystack[index])]
                        if current < rowCount {
                            current = Int(table[current * columnCount + Int(column)])
                        } else {
                            current = sparseNext(current, column)
                        }
                        if hasOutput[current] { found(outputs[current], index + 1) }
                    }
                }
            }
        }
        state = State(current)
    }

    private func sparseNext(_ from: Int, _ column: UInt8) -> Int {
        var state = from
        while state >= rowCount {
            for edge in Int(edgeStarts[state])..<Int(edgeStarts[state + 1])
            where edgeColumns[edge] == column { return Int(edgeTargets[edge]) }
            state = Int(fail[state])
        }
        return Int(table[state * columnCount + Int(column)])
    }

    /// Appends every pattern ID occurring in `haystack` into `result`,
    /// avoiding intermediate set allocations on the hot path.
    func matchIDs(in haystack: [UInt8], into result: inout Set<Int>) {
        var state = Self.start
        scan(haystack, from: &state) { ids, _ in result.formUnion(ids) }
    }

    /// The set of pattern IDs whose pattern occurs anywhere in `haystack`.
    func matchedIDs(in haystack: [UInt8]) -> Set<Int> {
        var result = Set<Int>()
        matchIDs(in: haystack, into: &result)
        return result
    }

    private static func fold(_ byte: UInt8) -> UInt8 {
        (byte >= 65 && byte <= 90) ? byte + 32 : byte  // A–Z → a–z
    }
}
