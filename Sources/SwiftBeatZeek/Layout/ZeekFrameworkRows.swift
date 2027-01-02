import Foundation
import SwiftFlowCore

// The records of files, anomalies and notices with Zeek's columns.
extension ZeekLayout {
    func file(_ event: FileEvent) -> ZeekRow {
        let file = event.file
        var row = ZeekRow(log: "files")
        row.setConnection(
            ts: file.start.map(event.time.unixTime(at:)) ?? event.time.wallClock.timeIntervalSince1970, uid: event.uid, originator: event.client,
            responder: event.server)
        row.set("fuid", file.fuid)
        row.set("source", Self.source(of: file))
        row.set("depth", 0)
        let hashes = [("MD5", file.md5), ("SHA1", file.sha1), ("SHA256", file.sha256)]
        row["analyzers"] = .list((file.saved == nil ? [] : ["EXTRACT"]) + hashes.filter { !$0.1.isEmpty }.map(\.0) + Self.contentAnalyzers(of: file))
        row.set("duration", seconds: file.duration.map(seconds))
        row.set("mime_type", file.mimeType)
        row.set("filename", file.name)
        // Whether the host that sent the file is local.
        row.set("local_orig", local.contains((file.fromClient ? event.client : event.server).address))
        row.set("is_orig", file.fromClient)
        let missing = file.missingBytes ?? 0
        row.set("seen_bytes", file.totalBytes - missing)
        // 0 means that something is missing, but not how much.
        row.set("total_bytes", file.missingBytes == 0 ? nil : file.totalBytes)
        row.set("missing_bytes", missing)
        row.set("overflow_bytes", 0)
        row.set("timedout", false)
        for (name, hash) in hashes where !hash.isEmpty { row.set(name.lowercased(), hash) }
        if let saved = file.saved {
            row.set("extracted", saved.name)
            row.set("extracted_cutoff", saved.isCutOff)
            row.set("extracted_size", saved.bytes)
        }
        return row
    }

    /// A certificate that a server sent. Zeek counts those as files too.
    func file(_ certificate: CertificateInfo, isHost: Bool, of transaction: Transaction, _ time: CaptureTime) -> ZeekRow {
        var row = Self.start("files", transaction, time)
        row.set("ts", seconds: time.wallClock.timeIntervalSince1970)
        row.set("fuid", FileUID.generate())
        row.set("source", transaction.type == "rdp" ? "RDP" : "SSL")
        row.set("depth", 0)
        row["analyzers"] = .list(["MD5", "SHA1", "SHA256", "X509"])
        row.set("mime_type", isHost ? "application/x-x509-user-cert" : "application/x-x509-ca-cert")
        row.set("duration", seconds: 0)
        row.set("local_orig", local.contains(transaction.server.address))
        row.set("is_orig", false)
        row.set("seen_bytes", certificate.extras?.byteCount ?? 0)
        row.set("missing_bytes", 0)
        row.set("overflow_bytes", 0)
        row.set("timedout", false)
        row.set("md5", certificate.extras?.md5)
        row.set("sha1", certificate.sha1)
        row.set("sha256", certificate.sha256)
        return row
    }

    private static func source(of file: FileObject) -> String {
        switch file.source.uppercased() {
        case "HTTP2", "HTTP3": "HTTP"
        case "FTP", "FTP-DATA": "FTP_DATA"
        default: file.source.uppercased()
        }
    }

    static func weird(_ weird: Weird) -> ZeekRow {
        var row = ZeekRow(log: "weird")
        row.set("ts", seconds: weird.timestamp.timeIntervalSince1970)
        row.set("uid", weird.uid)
        if let source = weird.source, let destination = weird.destination {
            row.setEndpoints(originator: source, responder: destination)
        }
        row.set("name", weird.name)
        row.set("addl", weird.detail)
        row.set("notice", false)
        row.set("peer", "zeek")
        row.set("source", weirdSources[weird.name])
        return row
    }

    /// The protocols that Zeek gives for the anomalies that it knows too.
    private static let weirdSources = [
        Weird.Name.badIPChecksum: "IP", Weird.Name.badTCPChecksum: "TCP", Weird.Name.badUDPChecksum: "UDP",
        Weird.Name.badICMPChecksum: "ICMP", Weird.Name.httpFramingAnomaly: "HTTP",
    ]
}

extension NoticeLogRecord {
    /// The notice with Zeek's columns. `suppressedFor` is how many seconds the
    /// same notice is not written again.
    public func zeekRow(suppressedFor seconds: Double) -> ZeekRow {
        var row = ZeekRow(log: "notice")
        row.set("ts", seconds: ts)
        row.set("uid", uid)
        if let connection {
            row.set("id.orig_h", connection.originatorAddress)
            row.set("id.orig_p", Int(connection.originatorPort))
            row.set("id.resp_h", connection.responderAddress)
            row.set("id.resp_p", Int(connection.responderPort))
            row.set("proto", connection.transport)
            row.set("p", Int(connection.responderPort))
        }
        row.set("fuid", file?.fuid)
        row.set("file_mime_type", file?.mimeType)
        row.set("file_desc", file?.description)
        row.set("note", note)
        row.set("msg", message)
        row.set("sub", subject)
        row.set("src", sourceAddress)
        row.set("dst", destinationAddress)
        row["actions"] = .list(["Notice::ACTION_LOG"])
        row["email_dest"] = .list([])
        row.set("suppress_for", seconds: seconds)
        return row
    }
}
