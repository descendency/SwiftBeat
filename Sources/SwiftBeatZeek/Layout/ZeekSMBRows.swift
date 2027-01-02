import Foundation
import SwiftFlowCore

/// An SMB connection in Zeek's three logs: `smb_cmd`, `smb_mapping` and
/// `smb_files`.
struct ZeekSMB: Sendable {
    /// Zeek writes the same file again after three minutes.
    private var recent: [ZeekRow: Double] = [:]
    private static let (repeatAfter, maxRecent) = (180.0, 10_000)
    private static let commands = [
        "NEGOTIATE": "NEGOTIATE_PROTOCOL"
    ]
    private static let dialects = [
        "0x0202": "2.0.2", "0x0210": "2.1", "0x0300": "3.0", "0x0302": "3.0.2", "0x0311": "3.1.1", "0x02ff": "2.1+",
    ]
    private static let logged: Set<String> = ["open", "rename", "delete"]

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let command = transaction.bufferText(.smbCommand)
        let share = transaction.bufferText(.smbShare)
        let code = transaction.bufferText(.smbStatus).flatMap { Int($0.dropFirst(2), radix: 16) }
        var out: [ZeekRow] = []
        var file = ZeekRow(log: "smb_files")
        file.setConnection(
            ts: time.start(of: transaction), uid: transaction.uid, originator: transaction.client,
            responder: transaction.server)
        file.set("size", 0)
        for facts in transaction.facts {
            if let action = facts["action"] { file.set("action", "SMB::FILE_" + action.uppercased().replacingOccurrences(of: "-", with: "_")) }
            // The server did not open the file, so nobody knows where it is.
            file.set("path", code == 0 ? share : nil)
            file.set("name", facts["name"].map { $0.isEmpty ? "<share_root>" : $0 })
            file.set("prev_name", facts["previousName"])
            file.set("size", facts["size"].flatMap(Int.init) ?? 0)
            for name in ["modified", "accessed", "created", "changed"] {
                file.set("times.\(name)", seconds: facts[name].flatMap(Double.init))
            }
            if code == 0, let action = facts["action"], Self.logged.contains(action), isNew(file, time) { out.append(file) }
        }
        if command == "TREE_CONNECT", code == 0 {
            var row = ZeekLayout.start("smb_mapping", transaction, time)
            row.set("path", share)
            row.set("share_type", transaction.details["share"].first?.uppercased())
            out.append(row)
        }
        // Zeek logs the answer, and not each step of a login.
        if let command, let code, code != 0xC000_0016, transaction.latency != nil {
            out.append(row(command, code, share, file, transaction, time))
        }
        return out
    }

    private func row(
        _ command: String, _ code: Int, _ share: String?, _ file: ZeekRow, _ transaction: Transaction,
        _ time: CaptureTime
    ) -> ZeekRow {
        var row = ZeekLayout.start("smb_cmd", transaction, time)
        row.set("command", Self.commands[command] ?? command)
        row.set("status", ZeekNames.ntStatus[code] ?? "unknown-\(code)")
        row.set("rtt", seconds: transaction.latency.map(seconds))
        row.set("version", "SMB2")
        row.set("tree", command == "TREE_DISCONNECT" ? nil : share)
        if command == "NEGOTIATE" { row.set("argument", transaction.bufferText(.smbDialect).flatMap { Self.dialects[$0.lowercased()] }) }
        for (name, value) in file.values { row["referenced_file.\(name)"] = value }
        return row
    }

    private mutating func isNew(_ file: ZeekRow, _ time: CaptureTime) -> Bool {
        // Without times it is not known whether it is the same file.
        guard file["times.modified"] != nil else { return true }
        var key = file
        for name in ["ts", "times.accessed"] { key[name] = nil }
        let now = time.wallClock.timeIntervalSince1970
        if let last = recent[key], now - last < Self.repeatAfter { return false }
        if recent.count >= Self.maxRecent { recent.removeAll() }
        recent[key] = now
        return true
    }
}
