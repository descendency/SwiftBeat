import Foundation
import SwiftFlowCore

// The records of Windows programs and OCSP answers with Zeek's columns. Zeek links both to `files` by the file ID.
extension ZeekLayout {
    /// What the contents of a file add to its record.
    static func contentRows(of file: FileObject, at seconds: Double) -> [ZeekRow] {
        switch file.contents {
        case .program(let program): program.isReadByZeek ? [pe(program, file.fuid, at: seconds)] : []
        case .ocspResponse(let response): response.answers.map { ocsp($0, file.fuid, at: seconds) }
        case .ocspRequest, nil: []
        }
    }

    /// The names of what reads the contents in Zeek.
    static func contentAnalyzers(of file: FileObject) -> [String] {
        switch file.contents {
        case .program: ["PE"]
        case .ocspRequest: ["OCSP_REQUEST"]
        case .ocspResponse: ["OCSP_REPLY"]
        case nil: []
        }
    }

    /// The OCSP answers that a server stapled to its handshake. Zeek counts those as files too.
    func stapledRows(of transaction: Transaction, _ time: CaptureTime) -> [ZeekRow] {
        transaction.ocsp.compactMap { $0.method == "stapled" ? $0.answer : nil }.flatMap { answer in
            let event = FileEvent(
                file: answer, uid: transaction.uid, time: time, client: transaction.client, server: transaction.server,
                transport: transaction.transport)
            var row = file(event)
            // Zeek does not know their size in advance.
            row["total_bytes"] = nil
            return [row] + Self.contentRows(of: answer, at: row["ts"]?.seconds ?? 0)
        }
    }

    private static func ocsp(_ answer: OCSPResponse.Answer, _ fuid: String, at seconds: Double) -> ZeekRow {
        var row = ZeekRow(log: "ocsp")
        row.set("ts", seconds: seconds)
        row.set("id", fuid)
        row.set("hashAlgorithm", answer.certificate.hashAlgorithm)
        row.set("issuerNameHash", hex(answer.certificate.issuerNameHash).uppercased())
        row.set("issuerKeyHash", hex(answer.certificate.issuerKeyHash).uppercased())
        row.set("serialNumber", answer.certificate.serialNumberHex.uppercased())
        switch answer.status {
        case .good: row.set("certStatus", "good")
        case .unknown: row.set("certStatus", "unknown")
        case .revoked(let date, let reason):
            row.set("certStatus", "revoked")
            row.set("revoketime", seconds: date.timeIntervalSince1970)
            row.set("revokereason", reason.map(OCSPResponse.reasonName))
        }
        row.set("thisUpdate", seconds: answer.thisUpdate.timeIntervalSince1970)
        row.set("nextUpdate", seconds: answer.nextUpdate?.timeIntervalSince1970)
        return row
    }

    private static func pe(_ program: PortableExecutable, _ fuid: String, at seconds: Double) -> ZeekRow {
        var row = ZeekRow(log: "pe")
        row.set("ts", seconds: seconds)
        row.set("id", fuid)
        row.set("machine", newMachines.contains(program.machine) ? nil : program.machineName)
        if row["machine"] == nil { row.set("machine", program.machine == 0 ? "UNKNOWN" : "unknown-\(program.machine)") }
        row.set("compile_ts", seconds: Double(program.timestamp))
        let header = program.optionalHeader
        row.set("is_exe", program.optionalHeaderSize > 0)
        row.set("is_64bit", !program.characteristics.contains(.machine32Bit))
        row.set("uses_aslr", header?.protections.contains(.dynamicBase) ?? false)
        row.set("uses_dep", header?.protections.contains(.noExecute) ?? false)
        row.set("uses_code_integrity", header?.protections.contains(.codeIntegrity) ?? false)
        row.set("uses_seh", header?.protections.contains(.noExceptionHandlers) != true)
        guard let header else { return row }
        let version = header.system
        row.set("os", systems["\(version.major).\(version.minor)"] ?? "unknown-\(version.major).\(version.minor)")
        let isKnown = ![5, 8, 16].contains(header.subsystem)
        row.set(
            "subsystem",
            header.subsystem == 0 ? "UNKNOWN" : isKnown ? program.subsystemName ?? "unknown-\(header.subsystem)" : "unknown-\(header.subsystem)")
        row.set("has_import_table", header.has(.imports))
        row.set("has_export_table", header.has(.exports))
        row.set("has_cert_table", header.has(.certificates))
        row.set("has_debug_data", header.has(.debug))
        row.set("section_names", list: program.sections.map(\.name))
        return row
    }

    /// Machines that Zeek has no names for.
    private static let newMachines: Set<UInt16> = [
        0x0162, 0x0184, 0x0284, 0x5032, 0x5064, 0x5128, 0x6232, 0x6264, 0xA641, 0xA64E,
    ]

    /// The versions of Windows, by the number that a program asks for.
    private static let systems = [
        "10.0": "Windows 10", "6.4": "Windows 10 Technical Preview", "6.3": "Windows 8.1 or Server 2012 R2",
        "6.2": "Windows 8 or Server 2012", "6.1": "Windows 7 or Server 2008 R2", "6.0": "Windows Vista or Server 2008",
        "5.2": "Windows XP x64 or Server 2003", "5.1": "Windows XP", "5.0": "Windows 2000", "4.90": "Windows Me",
        "4.10": "Windows 98", "4.0": "Windows 95 or NT 4.0", "3.51": "Windows NT 3.51", "3.50": "Windows NT 3.5",
        "3.2": "Windows 3.2", "3.11": "Windows for Workgroups 3.11", "3.10": "Windows 3.1 or NT 3.1",
        "3.0": "Windows 3.0", "2.11": "Windows 2.11", "2.10": "Windows 2.10", "2.0": "Windows 2.0",
        "1.4": "Windows 1.04", "1.3": "Windows 1.03", "1.1": "Windows 1.01", "1.0": "Windows 1.0",
    ]
}

extension PortableExecutable {
    /// Zeek gives up if the header is inside that of DOS, or has too many sections.
    fileprivate var isReadByZeek: Bool { headerOffset >= 64 && sectionCount <= Self.maximumSectionCount }
}
