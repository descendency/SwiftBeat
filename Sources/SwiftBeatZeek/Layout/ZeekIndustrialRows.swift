import SwiftFlowCore

// The logs of industrial networks: dnp3, known_modbus and modbus_register_change.

/// The messages of one DNP3 connection as Zeek logs them: a record for each message of a
/// device, with the last one of the master before it, whether or not that is its answer. A
/// last message of the master without any has a record at the end.
struct ZeekDNP3: Sendable {
    private var latestAnswer = -Double.infinity
    private var waiting: ZeekRow?
    private var waitingSince = 0.0

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        var rows: [ZeekRow] = []
        // A check of the link has no facts.
        for facts in transaction.facts {
            let moment = facts.time.map(time.unixTime) ?? 0
            var row = ZeekLayout.start("dnp3", transaction, time, facts)
            if facts.isFromClient {
                // The record of a request without an answer comes late.
                guard moment >= latestAnswer, moment >= waitingSince else { continue }
                row.set("fc_request", Self.name(facts["function"]))
                (waiting, waitingSince) = (row, moment)
            } else {
                row.set("fc_request", Self.name(facts["lastRequest"]))
                row.set("fc_reply", Self.name(facts["function"]))
                row.set("iin", facts["indications"].flatMap(Int.init))
                rows.append(row)
                latestAnswer = max(latestAnswer, moment)
                if waitingSince <= moment { waiting = nil }
            }
        }
        return rows
    }

    mutating func finish() -> [ZeekRow] {
        defer { waiting = nil }
        return waiting.map { [$0] } ?? []
    }

    /// Zeek has another word for what it does not know.
    private static func name(_ function: String?) -> String? {
        guard let function, function.hasPrefix("FUNCTION_") else { return function }
        return "unknown-" + function.dropFirst(9)
    }
}

/// What is known about the devices of Modbus: which hosts ask and which answer, and the
/// holding registers that were read.
struct ZeekModbusDevices: Sendable {
    private struct Host: Hashable, Sendable {
        let address: String
        let isMaster: Bool
    }
    private struct Register: Sendable {
        var value: Int
        var since: Double
    }
    private struct Device: Sendable {
        var registers: [Int: Register] = [:]
        var lastRead = 0.0
    }

    /// When each host was logged. Zeek logs one again after a day.
    private var hosts: [Host: Double] = [:]
    /// By address, like Zeek's. So the units behind one gateway share their registers.
    private var devices: [String: Device] = [:]
    private var registerCount = 0
    private let maxHosts: Int
    private let maxDevices: Int
    /// Of all devices together. Zeek has a limit of 10,000 for each.
    private let maxRegisters: Int

    init(maxHosts: Int = 100_000, maxDevices: Int = 10_000, maxRegisters: Int = 500_000) {
        (self.maxHosts, self.maxDevices, self.maxRegisters) = (maxHosts, maxDevices, maxRegisters)
    }

    mutating func rows(for transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        let start = transaction.facts.first?.time.map(time.unixTime) ?? time.start(of: transaction)
        return [true, false].compactMap { isMaster in
            host(isMaster ? transaction.client : transaction.server, isMaster: isMaster, at: start)
        } + changes(in: transaction, time)
    }

    private mutating func host(_ endpoint: FlowEndpoint, isMaster: Bool, at now: Double) -> ZeekRow? {
        let host = Host(address: endpoint.address.description, isMaster: isMaster)
        if let last = hosts[host], now - last < 86_400 { return nil }
        if hosts.count >= maxHosts { hosts.removeAll() }
        hosts[host] = now
        var row = ZeekRow(log: "known_modbus")
        row.set("ts", seconds: now)
        row.set("host", host.address)
        row.set("device_type", isMaster ? "Known::MODBUS_MASTER" : "Known::MODBUS_SLAVE")
        return row
    }

    /// A record for each register that had another value when it was last read.
    private mutating func changes(in transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        guard let first = transaction.fact("register").flatMap(Int.init),
            let answer = transaction.facts.first(where: { $0["values"] != nil }),
            let values = answer["values"]?.split(separator: ",").compactMap({ Int($0) })
        else { return [] }
        let now = answer.time.map(time.unixTime) ?? time.start(of: transaction)
        let address = transaction.server.address.description
        var device = devices.removeValue(forKey: address) ?? Device()
        registerCount -= device.registers.count
        device.lastRead = now
        var rows: [ZeekRow] = []
        // Zeek counts the registers from 1, as manuals do, and the protocol from 0.
        for (number, value) in zip((first + 1)..., values) {
            guard let old = device.registers[number] else {
                device.registers[number] = Register(value: value, since: now)
                continue
            }
            guard old.value != value else { continue }
            device.registers[number] = Register(value: value, since: now)
            var row = ZeekLayout.start("modbus_register_change", transaction, time, answer)
            row.set("register", number)
            row.set("old_val", old.value)
            row.set("new_val", value)
            row.set("delta", seconds: now - old.since)
            rows.append(row)
        }
        while !devices.isEmpty, devices.count >= maxDevices || registerCount + device.registers.count > maxRegisters {
            forget()
        }
        registerCount += device.registers.count
        devices[address] = device
        return rows
    }

    /// Drops the tenth of the devices that was not read for longest. One at a time would mean to
    /// search all of them for each new device.
    private mutating func forget() {
        for (address, device) in devices.sorted(by: { $0.value.lastRead < $1.value.lastRead }).prefix(devices.count / 10 + 1) {
            devices[address] = nil
            registerCount -= device.registers.count
        }
    }
}
