import Foundation
import SwiftFlowCore

/// One `pe.log` line: the headers of a Windows program in a file. `fuid` is that of `files.log`.
public struct PELogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var fuid: String
    public var uid: String?
    public var source: String
    public var name: String?
    /// The name of the specification, such as `AMD64`, or the number.
    public var machine: String
    public var compileTime: Double
    /// The oldest version of Windows that the program runs on.
    public var system: String?
    public var subsystem: String?
    /// Whether it is a program or library, and not an object file.
    public var isProgram: Bool
    public var isLibrary: Bool
    // The rest is `nil` for object files, and if the headers are cut off.
    public var is64Bit, usesASLR, usesDEP, usesCodeIntegrity, usesSEH: Bool?
    public var hasImports, hasExports, hasCertificates, hasDebugData, isDotNet: Bool?
    public var sections: [String]

    private enum CodingKeys: String, CodingKey {
        case ts, fuid
        case uid = "conn_uid"
        case source
        case name = "filename"
        case machine
        case compileTime = "compile_ts"
        case system = "os"
        case subsystem
        case isProgram = "is_exe"
        case isLibrary = "is_dll"
        case is64Bit = "is_64bit"
        case usesASLR = "uses_aslr"
        case usesDEP = "uses_dep"
        case usesCodeIntegrity = "uses_code_integrity"
        case usesSEH = "uses_seh"
        case hasImports = "has_import_table"
        case hasExports = "has_export_table"
        case hasCertificates = "has_cert_table"
        case hasDebugData = "has_debug_data"
        case isDotNet = "is_dotnet"
        case sections = "section_names"
    }

    public static let logHeader = [
        "ts", "fuid", "conn_uid", "source", "filename", "machine", "compile_ts", "os", "subsystem", "is_exe", "is_dll",
        "is_64bit", "uses_aslr", "uses_dep", "uses_code_integrity", "uses_seh", "has_import_table",
        "has_export_table", "has_cert_table", "has_debug_data", "is_dotnet", "section_names",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.add(seconds: ts)
        line.add(verbatim: fuid)
        line.add(uid)
        line.add(verbatim: source)
        line.add(name)
        line.add(machine)
        line.add(seconds: compileTime)
        line.add(system)
        line.add(subsystem)
        for flag in [
            isProgram, isLibrary, is64Bit, usesASLR, usesDEP, usesCodeIntegrity, usesSEH, hasImports, hasExports,
            hasCertificates, hasDebugData, isDotNet,
        ] {
            line.add(verbatim: flag.map { $0 ? "T" : "F" } ?? "-")
        }
        line.add(sections)
        return line.text
    }

    /// `nil` if the file is no Windows program.
    public init?(event: FileEvent) {
        self.init(file: event.file, uid: event.uid, ts: event.time.wallClock.timeIntervalSince1970)
    }

    public init?(file: FileObject, uid: String?, ts: Double) {
        guard case .program(let program)? = file.contents else { return nil }
        self.ts = ts
        fuid = file.fuid
        self.uid = uid
        source = file.source
        name = file.name
        machine = program.machineName ?? String(program.machine)
        compileTime = Double(program.timestamp)
        isProgram = program.optionalHeaderSize > 0
        isLibrary = program.isLibrary
        sections = program.sections.map(\.name)
        guard let header = program.optionalHeader else { return }
        system = "\(header.system.major).\(header.system.minor)"
        subsystem = program.subsystemName ?? String(header.subsystem)
        is64Bit = header.is64Bit
        usesASLR = header.protections.contains(.dynamicBase)
        usesDEP = header.protections.contains(.noExecute)
        usesCodeIntegrity = header.protections.contains(.codeIntegrity)
        usesSEH = !header.protections.contains(.noExceptionHandlers)
        hasImports = header.has(.imports)
        hasExports = header.has(.exports)
        hasCertificates = header.has(.certificates)
        hasDebugData = header.has(.debug)
        isDotNet = header.has(.commonLanguageRuntime)
    }
}

/// One `ocsp.log` line: what was said about one certificate, or that an answer said nothing.
public struct OCSPLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    /// The answer in `files.log`. Only Zeek's layout has stapled answers there.
    public var fuid: String?
    /// The HTTP method, or `stapled`.
    public var method: String?
    /// Whether the answer is one, such as `successful` or `tryLater`.
    public var status: String?
    public var hashAlgorithm, issuerNameHash, issuerKeyHash, serial: String?
    /// `good`, `revoked` or `unknown`.
    public var certificateStatus: String?
    public var revocationTime: Double?
    public var revocationReason: String?
    public var thisUpdate, nextUpdate, producedAt: Double?
    /// The name of who answered, or the hash of its key.
    public var responder: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case fuid, method, status
        case hashAlgorithm = "hash_algorithm"
        case issuerNameHash = "issuer_name_hash"
        case issuerKeyHash = "issuer_key_hash"
        case serial
        case certificateStatus = "cert_status"
        case revocationTime = "revoke_time"
        case revocationReason = "revoke_reason"
        case thisUpdate = "this_update"
        case nextUpdate = "next_update"
        case producedAt = "produced_at"
        case responder
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "fuid", "method", "status", "hash_algorithm",
        "issuer_name_hash", "issuer_key_hash", "serial", "cert_status", "revoke_time", "revoke_reason", "this_update",
        "next_update", "produced_at", "responder",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort), responder: (responderAddress, responderPort))
        for text in [fuid, method, status, hashAlgorithm, issuerNameHash, issuerKeyHash, serial, certificateStatus] {
            line.add(text)
        }
        line.add(seconds: revocationTime)
        line.add(revocationReason)
        line.add(seconds: thisUpdate)
        line.add(seconds: nextUpdate)
        line.add(seconds: producedAt)
        line.add(responder)
        return line.text
    }

    /// One record for each certificate, or one if none is named.
    public static func records(transaction: Transaction, time: CaptureTime) -> [OCSPLogRecord] {
        transaction.ocsp.flatMap { exchange in
            exchange.results.map {
                OCSPLogRecord(
                    exchange, $0, uid: transaction.uid,
                    originator: (transaction.client.address.description, transaction.client.port),
                    responder: (transaction.server.address.description, transaction.server.port),
                    ts: time.wallClock.timeIntervalSince1970)
            }
        }
    }

    public init(
        _ exchange: OCSPExchange, _ result: OCSPExchange.Result, uid: String?,
        originator: (address: String, port: UInt16), responder: (address: String, port: UInt16), ts: Double
    ) {
        self.ts = ts
        self.uid = uid
        originatorAddress = originator.address
        originatorPort = originator.port
        responderAddress = responder.address
        responderPort = responder.port
        fuid = exchange.answer?.fuid
        method = exchange.method
        let response = exchange.response
        status = response?.statusName
        if let certificate = result.certificate {
            hashAlgorithm = certificate.hashAlgorithm
            issuerNameHash = hex(certificate.issuerNameHash)
            issuerKeyHash = hex(certificate.issuerKeyHash)
            serial = certificate.serialNumberHex
        }
        switch result.answer?.status {
        case .good: certificateStatus = "good"
        case .unknown: certificateStatus = "unknown"
        case .revoked(let date, let reason):
            certificateStatus = "revoked"
            revocationTime = date.timeIntervalSince1970
            revocationReason = reason.map(OCSPResponse.reasonName)
        case nil: break
        }
        thisUpdate = result.answer?.thisUpdate.timeIntervalSince1970
        nextUpdate = result.answer?.nextUpdate?.timeIntervalSince1970
        producedAt = response?.producedAt?.timeIntervalSince1970
        switch response?.responder {
        case .name(let name): self.responder = name
        case .keyHash(let hash): self.responder = hex(hash)
        case nil: break
        }
    }
}

/// Two lowercase digits for each byte.
func hex(_ bytes: Data) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var text: [UInt8] = []
    for byte in bytes { text += [digits[Int(byte >> 4)], digits[Int(byte & 15)]] }
    return String(decoding: text, as: UTF8.self)
}
