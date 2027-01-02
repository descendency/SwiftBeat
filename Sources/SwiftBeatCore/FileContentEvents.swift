import SwiftBeatZeek
import SwiftFlowCore

extension PolicyEvent {
    /// A Windows program in a file raises `file_pe`, and each certificate that an OCSP message is about
    /// `ocsp_status`. The fields are the columns of `pe.log` and `ocsp.log`.
    static func contentEvents(_ event: TransactionEvent, ts: Double) -> [PolicyEvent] {
        let programs = event.files.compactMap { file in
            PELogRecord(file: file, uid: event.uid, ts: ts).map { program(event, $0, fromClient: file.fromClient) }
        }
        return programs + event.ocsp.flatMap { exchange in
            exchange.results.map { status(event, exchange, $0, ts: ts) }
        }
    }

    private static func program(_ event: TransactionEvent, _ record: PELogRecord, fromClient: Bool) -> PolicyEvent {
        var fields = endpointFields(client: event.client, server: event.server)
        func flag(_ value: Bool?) -> PolicyValue { value.map(PolicyValue.bool) ?? .unset }
        fields["uid"] = text(event.uid)
        fields["is_orig"] = .bool(fromClient)
        fields["fuid"] = .string(record.fuid)
        fields["source"] = .string(record.source)
        fields["filename"] = text(record.name)
        fields["machine"] = .string(record.machine)
        fields["compile_ts"] = .double(record.compileTime)
        fields["os"] = text(record.system)
        fields["subsystem"] = text(record.subsystem)
        fields["is_exe"] = .bool(record.isProgram)
        fields["is_dll"] = .bool(record.isLibrary)
        fields["is_64bit"] = flag(record.is64Bit)
        fields["uses_aslr"] = flag(record.usesASLR)
        fields["uses_dep"] = flag(record.usesDEP)
        fields["uses_code_integrity"] = flag(record.usesCodeIntegrity)
        fields["uses_seh"] = flag(record.usesSEH)
        fields["has_import_table"] = flag(record.hasImports)
        fields["has_export_table"] = flag(record.hasExports)
        fields["has_cert_table"] = flag(record.hasCertificates)
        fields["has_debug_data"] = flag(record.hasDebugData)
        fields["is_dotnet"] = flag(record.isDotNet)
        fields["section_names"] = record.sections.isEmpty ? .unset : .string(record.sections.joined(separator: ","))
        return PolicyEvent(name: "file_pe", ts: record.ts, fields: fields)
    }

    private static func status(
        _ event: TransactionEvent, _ exchange: OCSPExchange, _ result: OCSPExchange.Result, ts: Double
    ) -> PolicyEvent {
        let record = OCSPLogRecord(
            exchange, result, uid: event.uid, originator: (event.client.address, event.client.port),
            responder: (event.server.address, event.server.port), ts: ts)
        var fields = endpointFields(client: event.client, server: event.server)
        func time(_ value: Double?) -> PolicyValue { value.map(PolicyValue.double) ?? .unset }
        fields["uid"] = text(event.uid)
        fields["fuid"] = text(record.fuid)
        fields["method"] = text(record.method)
        fields["status"] = text(record.status)
        fields["hash_algorithm"] = text(record.hashAlgorithm)
        fields["issuer_name_hash"] = text(record.issuerNameHash)
        fields["issuer_key_hash"] = text(record.issuerKeyHash)
        fields["serial"] = text(record.serial)
        fields["cert_status"] = text(record.certificateStatus)
        fields["revoke_time"] = time(record.revocationTime)
        fields["revoke_reason"] = text(record.revocationReason)
        fields["this_update"] = time(record.thisUpdate)
        fields["next_update"] = time(record.nextUpdate)
        fields["produced_at"] = time(record.producedAt)
        fields["responder"] = text(record.responder)
        // An old answer may hide that the certificate was revoked since.
        fields["is_expired"] = record.nextUpdate.map { .bool(ts > $0) } ?? .unset
        return PolicyEvent(name: "ocsp_status", ts: ts, fields: fields)
    }

    private static func text(_ value: String?) -> PolicyValue { value.map(PolicyValue.string) ?? .unset }
}
