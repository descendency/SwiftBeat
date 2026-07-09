import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Parses one direction of an SSH connection: the cleartext identifier
/// banner (`SSH-2.0-OpenSSH_9.6`) and the KEXINIT algorithm lists, from
/// which the HASSH fingerprint is derived. Everything after key exchange
/// is encrypted and ignored.
struct SSHDirectionParser {
    private(set) var version: String?
    private(set) var hassh: String?
    private var buffer: [UInt8] = []
    private var bannerDone = false
    private var kexDone = false

    /// Guards against unbounded buffering on non-SSH or malformed input.
    private let maxBuffer = 1 << 16

    /// Feeds bytes; `isClient` picks the c2s vs s2c algorithm lists for
    /// HASSH. Returns true once both the banner and KEXINIT are parsed.
    mutating func consume(_ data: Data, isClient: Bool) -> Bool {
        guard !(bannerDone && kexDone) else { return true }
        buffer.append(contentsOf: data)
        if buffer.count > maxBuffer { bannerDone = true; kexDone = true; return false }

        if !bannerDone { parseBanner() }
        if bannerDone, !kexDone { parseKexInit(isClient: isClient) }
        return bannerDone && kexDone
    }

    /// The banner is the first CRLF- (or LF-) terminated line beginning
    /// with `SSH-`.
    private mutating func parseBanner() {
        // SSH allows pre-banner lines, but the identifier line starts
        // with "SSH-"; scan for it, then to its line end.
        guard let start = firstIndexOfSSH() else {
            if buffer.count > 512 { bannerDone = true }  // not SSH after all
            return
        }
        guard let lineEnd = indexOfLF(from: start) else { return }  // need more
        var end = lineEnd
        if end > start, buffer[end - 1] == 13 { end -= 1 }  // trim CR
        version = String(decoding: buffer[start..<end], as: UTF8.self)
        buffer.removeFirst(lineEnd + 1)
        bannerDone = true
    }

    /// Finds the first KEXINIT (message code 20) in the binary packet
    /// stream and derives HASSH from its algorithm lists.
    private mutating func parseKexInit(isClient: Bool) {
        // SSH binary packet: uint32 packet_length, byte padding_length,
        // payload[packet_length - padding_length - 1], padding.
        var scanner = ByteScanner(buffer)
        guard let packetLength = scanner.u32().map(Int.init),
              let paddingLength = scanner.u8().map(Int.init),
              packetLength >= paddingLength + 1
        else {
            if buffer.count > maxBuffer { kexDone = true }
            return
        }
        let payloadLength = packetLength - paddingLength - 1
        guard let payload = scanner.take(payloadLength) else { return }  // need more

        if let hassh = Self.hassh(fromKexInit: payload, isClient: isClient) {
            self.hassh = hassh
        }
        kexDone = true
    }

    /// Computes HASSH (client) or HASSHServer from a KEXINIT payload —
    /// the MD5 of `kex;encryption;mac;compression`, using the c2s lists
    /// for the client and the s2c lists for the server.
    static func hassh(fromKexInit payload: [UInt8], isClient: Bool) -> String? {
        var s = ByteScanner(payload)
        guard s.u8() == 20 else { return nil }   // SSH_MSG_KEXINIT
        guard s.skip(16) else { return nil }     // cookie

        // Ten name-lists follow, in this order.
        var lists: [String] = []
        for _ in 0..<10 {
            guard let length = s.u32().map(Int.init), let bytes = s.take(length) else { return nil }
            lists.append(String(decoding: bytes, as: UTF8.self))
        }
        let kex = lists[0]
        let encryption = isClient ? lists[2] : lists[3]
        let mac = isClient ? lists[4] : lists[5]
        let compression = isClient ? lists[6] : lists[7]

        let input = "\(kex);\(encryption);\(mac);\(compression)"
        let digest = Insecure.MD5.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func firstIndexOfSSH() -> Int? {
        let marker: [UInt8] = Array("SSH-".utf8)
        guard buffer.count >= marker.count else { return nil }
        var i = 0
        while i <= buffer.count - marker.count {
            if Array(buffer[i..<i + marker.count]) == marker { return i }
            i += 1
        }
        return nil
    }

    private func indexOfLF(from start: Int) -> Int? {
        var i = start
        while i < buffer.count {
            if buffer[i] == 10 { return i }
            i += 1
        }
        return nil
    }
}

/// Per-connection SSH analyzer. Reports the handshake as a transaction:
/// the client's version banner as the "query", the server's as the
/// "response", with HASSH / HASSHServer fingerprints. No decryption.
public struct SSHConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [22]

    public static func matchesContent(_ data: Data) -> Bool {
        data.starts(with: Array("SSH-".utf8))
    }

    private let id: TCPConnectionID
    private var clientParser = SSHDirectionParser()
    private var serverParser = SSHDirectionParser()
    private var clientReady = false
    private var serverReady = false
    private var emitted = false
    private var firstSeen: Duration?

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [TransactionEvent] {
        switch event {
        case .data(.clientToServer, let data):
            if firstSeen == nil { firstSeen = now }
            if !clientReady { clientReady = clientParser.consume(data, isClient: true) }
            return complete(at: now)
        case .data(.serverToClient, let data):
            if firstSeen == nil { firstSeen = now }
            if !serverReady { serverReady = serverParser.consume(data, isClient: false) }
            return complete(at: now)
        case .gap:
            return []
        case .closed:
            // Emit whatever we recovered if we at least saw both banners.
            if !emitted, clientParser.version != nil, serverParser.version != nil {
                emitted = true
                return [makeEvent(at: now)]
            }
            return []
        }
    }

    private mutating func complete(at now: Duration) -> [TransactionEvent] {
        guard !emitted, clientReady, serverReady else { return [] }
        emitted = true
        return [makeEvent(at: now)]
    }

    private func makeEvent(at now: Duration) -> TransactionEvent {
        var fields: [TransactionField: [UInt8]] = [:]
        if let v = clientParser.version { fields[.sshClientVersion] = Array(v.utf8) }
        if let v = serverParser.version { fields[.sshServerVersion] = Array(v.utf8) }
        if let h = clientParser.hassh { fields[.sshHassh] = Array(h.utf8) }
        if let h = serverParser.hassh { fields[.sshHasshServer] = Array(h.utf8) }
        let start = firstSeen ?? now
        return TransactionEvent(
            type: "ssh",
            transport: "tcp",
            client: id.client,
            server: id.server,
            startSeconds: start.secondsDouble,
            durationMilliseconds: (now - start).secondsDouble * 1000,
            status: .ok,
            query: clientParser.version,
            response: serverParser.version,
            bytesOut: 0,
            bytesIn: 0,
            inspectionFields: fields
        )
    }
}
