import Foundation
import SwiftFlowCore
import Testing

@testable import SwiftBeatCore
@testable import SwiftBeatZeek

/// The logs and policy events of Windows programs and OCSP. The OCSP messages are from the `cryptography` package
/// of Python, and the program from Microsoft's "PE Format".
@Suite("File contents")
struct FileContentTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 44000)
    private let server = FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)
    private let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 100), offset: .zero)

    private static let request = Data(
        base64Encoded: "MG8wbTBGMEQwQjAJBgUrDgMCGgUABBS/cFLIucD3YMiRI+CZgV6ywDlCJgQU5VDYSBZFF5nc2aISOtL60wkHX4cCCQCPABEiM0RV"
            + "ZqIjMCEwHwYJKwYBBQUHMAECBBIEEDAxMjM0NTY3ODlhYmNkZWY=")!
    private static let revoked = Data(
        base64Encoded: "MIIBBAoBAKCB/jCB+wYJKwYBBQUHMAEBBIHtMIHqMIGSohYEFOVQ2EgWRReZ3NmiEjrS+tMJB1+HGA8yMDI3MDEwMjA3NTQxN1ow"
            + "ZzBlMDowCQYFKw4DAhoFAAQUv3BSyLnA92DIkSPgmYFessA5QiYEFOVQ2EgWRReZ3NmiEjrS+tMJB1+HAgEFoRYYDzIwMjQwMTAx"
            + "MTIwMDAwWqADCgEBGA8yMDI0MDEwMjEyMDAwMFowCgYIKoZIzj0EAwIDRwAwRAIgVE8dCo2pl3WxpdNlTT0JrdJ8ahZipMVfW9MR"
            + "dETNT/sCIC62Z6Ad+TwmFxkJhOcX+0T4BjjUm0ZkYvukbsFLpVn4")!

    /// `system` is the version of Windows, and `size` that of the optional header.
    private static func program(
        machine: Int = 0x8664, characteristics: Int = 0x2022, subsystem: Int = 2, system: (Int, Int) = (6, 1), size: Int = 240,
        offset: Int = 64
    ) -> Data {
        func le(_ value: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * $0)) }) }
        var file = Data("MZ".utf8) + Data(count: 58) + le(offset, 4) + Data(count: max(0, offset - 64))
        file = file.prefix(offset) + Data("PE\0\0".utf8) + le(machine, 2) + le(2, 2) + le(1_700_000_000, 4) + Data(count: 8)
        file += le(size, 2) + le(characteristics, 2)
        guard size > 0 else { return file + Data(count: 80) }
        file += le(0x20B, 2) + Data(count: 38) + le(system.0, 2) + le(system.1, 2) + Data(count: 24) + le(subsystem, 2)
        file += le(0x0540, 2) + Data(count: 36) + le(16, 4) + Data(count: 12) + le(40, 4) + Data(count: 112)
        if offset < 64 { file.replaceSubrange(60..<64, with: le(offset, 4)) }
        return file + Data(".text\0\0\0".utf8) + Data(count: 32) + Data("a,b\0\0\0\0\0".utf8) + Data(count: 32)
    }

    private func file(_ contents: FileContents?, _ source: String = "HTTP") -> FileObject {
        var file = FileObject(
            fuid: "F1", source: source, fromClient: false, mimeType: nil, totalBytes: 9, md5: "aa", sha256: "cc", name: "a.dll",
            sha1: "bb")
        file.contents = contents
        return file
    }

    private func event(_ file: FileObject) -> FlowEvent {
        .file(FileEvent(file: file, uid: "C1", time: time, client: client, server: server, transport: .tcp))
    }

    private func transaction(_ type: String, _ ocsp: [OCSPExchange], files: [FileObject] = []) -> Transaction {
        var out = Transaction(
            type: type, transport: .tcp, client: client, server: server, start: .zero, latency: nil, status: .ok, query: "POST /",
            response: "200 OK", bytesOut: 1, bytesIn: 1, uid: "C1", files: files)
        out.ocsp = ocsp
        return out
    }

    private func zeek(_ row: ZeekRow) throws -> [String: String] {
        let schema = try #require(ZeekLayout.schema(of: row.log))
        let values = row.line(schema).components(separatedBy: "\t")
        #expect(values.count == schema.columns.count)
        return Dictionary(uniqueKeysWithValues: zip(schema.columns.map(\.name), values))
    }

    private func own(_ line: ZeekLine) throws -> [String: String] {
        let header = try #require(ZeekEventRenderer.header(for: line.log)).components(separatedBy: "\t")
        let values = line.line.components(separatedBy: "\t")
        #expect(values.count == header.count)
        return Dictionary(uniqueKeysWithValues: zip(header, values))
    }

    @Test("pe.log has the headers of a program")
    func program() throws {
        let program = try #require(PortableExecutable(Self.program()))
        let lines = ZeekEventRenderer().lines(for: event(file(.program(program))))
        #expect(lines.map(\.log) == ["files", "pe"])
        let row = try own(lines[1])
        #expect(row["fuid"] == "F1" && row["conn_uid"] == "C1" && row["filename"] == "a.dll" && row["machine"] == "AMD64")
        #expect(row["compile_ts"] == "1700000000.000000" && row["os"] == "6.1" && row["subsystem"] == "WINDOWS_GUI")
        #expect(row["is_dll"] == "T" && row["uses_aslr"] == "T" && row["uses_dep"] == "T" && row["uses_seh"] == "F")
        #expect(row["uses_code_integrity"] == "F" && row["has_import_table"] == "T" && row["has_export_table"] == "F")
        #expect(row["section_names"] == ".text,a\\x2cb")
        let json = try ZeekEventRenderer().jsonLines(for: event(file(.program(program))), encoder: JSONEncoder())
        #expect(json[1].line.contains("\"has_import_table\":true"))
        #expect(ZeekEventRenderer().lines(for: event(file(nil))).map(\.log) == ["files"])
        // Cut off behind the file header.
        let start = try #require(PortableExecutable(Self.program().prefix(100)))
        let short = try own(ZeekEventRenderer().lines(for: event(file(.program(start))))[1])
        #expect(short["machine"] == "AMD64" && short["is_exe"] == "T" && short["is_64bit"] == "-" && short["section_names"] == "-")
    }

    @Test("pe.log in Zeek's layout")
    func zeekProgram() throws {
        func rows(_ data: Data) throws -> [[String: String]] {
            var layout = ZeekLayout()
            let program = try #require(PortableExecutable(data))
            let all = layout.rows(for: event(file(.program(program))))
            return try #require(all).map(zeek)
        }
        let found = try rows(Self.program())
        #expect(found.count == 2 && found[0]["analyzers"] == "MD5,SHA1,SHA256,PE" && found[0]["fuid"] == found[1]["id"])
        #expect(found[1]["os"] == "Windows 7 or Server 2008 R2" && found[1]["machine"] == "AMD64" && found[1]["uses_seh"] == "F")
        #expect(found[1]["is_exe"] == "T" && found[1]["is_64bit"] == "T" && found[1]["has_debug_data"] == "F")
        let odd = try rows(Self.program(machine: 0x5064, characteristics: 0x0102, subsystem: 16, system: (7, 7)))[1]
        #expect(odd["machine"] == "unknown-20580" && odd["subsystem"] == "unknown-16" && odd["os"] == "unknown-7.7" && odd["is_64bit"] == "F")
        let object = try rows(Self.program(machine: 0, size: 0))[1]
        #expect(object["machine"] == "UNKNOWN" && object["is_exe"] == "F" && object["uses_seh"] == "T" && object["os"] == "-")
        #expect(object["section_names"] == "-" && object["has_import_table"] == "-" && object["uses_aslr"] == "F")
        // Zeek does not read a header inside that of DOS.
        #expect(try rows(Self.program(offset: 32)).count == 1)
    }

    @Test("ocsp.log has each certificate of a question and its answer")
    func ocsp() throws {
        let request = try #require(OCSPRequest(der: Self.request))
        let response = try #require(OCSPResponse(der: Self.revoked))
        let answer = file(.ocspResponse(response))
        let exchange = OCSPExchange(method: "POST", request: request, answer: answer)
        let event = FlowEvent.transaction(transaction("http", [exchange], files: [answer]), time)
        let rows = try ZeekEventRenderer().lines(for: event).filter { $0.log == "ocsp" }.map(own)
        #expect(rows.count == 2)
        #expect(rows[0]["fuid"] == "F1" && rows[0]["method"] == "POST" && rows[0]["status"] == "successful" && rows[0]["serial"] == "05")
        #expect(rows[0]["cert_status"] == "revoked" && rows[0]["revoke_time"] == "1704110400.000000")
        #expect(rows[0]["revoke_reason"] == "keyCompromise" && rows[0]["next_update"] == "-" && rows[0]["hash_algorithm"] == "sha1")
        #expect(rows[0]["responder"] == "e550d84816451799dcd9a2123ad2fad309075f87")
        // That was asked, but not answered.
        #expect(rows[1]["serial"] == "8f00112233445566" && rows[1]["cert_status"] == "-")
        let lonely = OCSPExchange(method: "GET", request: request)
        let row = try own(ZeekEventRenderer().lines(for: .transaction(transaction("http", [lonely]), time)).last!)
        #expect(row["fuid"] == "-" && row["status"] == "-" && row["serial"] == "8f00112233445566")
    }

    @Test("ocsp.log in Zeek's layout, and the files of stapled answers")
    func zeekOCSP() throws {
        let response = try #require(OCSPResponse(der: Self.revoked))
        var layout = ZeekLayout()
        let all = layout.rows(for: event(file(.ocspResponse(response))))
        let found = try #require(all).map(zeek)
        #expect(found.count == 2 && found[0]["analyzers"] == "MD5,SHA1,SHA256,OCSP_REPLY")
        #expect(found[1]["id"] == "F1" && found[1]["issuerNameHash"] == "BF7052C8B9C0F760C89123E099815EB2C0394226")
        #expect(found[1]["serialNumber"] == "05" && found[1]["certStatus"] == "revoked" && found[1]["revokereason"] == "keyCompromise")
        #expect(found[1]["revoketime"] == "1704110400.000000" && found[1]["nextUpdate"] == "-" && found[1]["hashAlgorithm"] == "sha1")
        let request = try #require(OCSPRequest(der: Self.request))
        let asked = layout.rows(for: event(file(.ocspRequest(request))))
        #expect(asked?.count == 1)

        let stapled = transaction("tls", [OCSPExchange(method: "stapled", answer: file(.ocspResponse(response), "SSL"))])
        let logged = layout.rows(for: .transaction(stapled, time))
        let rows = try #require(logged)
        #expect(rows.map(\.log) == ["ssl", "files", "ocsp"])
        let staple = try zeek(rows[1])
        #expect(staple["source"] == "SSL" && staple["is_orig"] == "F" && staple["total_bytes"] == "-" && staple["seen_bytes"] == "9")
        #expect(try zeek(rows[2])["id"] == staple["fuid"])
    }

    @Test("Policies see programs and OCSP")
    func policy() throws {
        let program = file(.program(try #require(PortableExecutable(Self.program()))))
        let response = try #require(OCSPResponse(der: Self.revoked))
        let exchange = OCSPExchange(method: "stapled", answer: file(.ocspResponse(response), "SSL"))
        let event = NetworkEvent.transaction(TransactionEvent(transaction: transaction("http", [exchange], files: [program])), time.wallClock)
        let events = PolicyEvent.from(event)
        let pe = try #require(events.first { $0.name == "file_pe" })
        #expect(pe["uses_aslr"] == .bool(true) && pe["is_orig"] == .bool(false) && pe["section_names"] == .string(".text,a,b"))
        #expect(pe["compile_ts"] == .double(1_700_000_000) && pe["id.resp_p"] == .port(80))
        let status = try #require(events.first { $0.name == "ocsp_status" })
        #expect(status["cert_status"] == .string("revoked") && status["serial"] == .string("05") && status["is_expired"] == .unset)
        #expect(events.filter { $0.name == "ocsp_status" }.count == 1)
    }
}
