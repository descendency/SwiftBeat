import Foundation

/// A parsed HTTP start line plus headers.
struct HTTPHead {
    enum Kind {
        case request(method: String, target: String, version: String)
        case response(version: String, status: Int, reason: String)
    }
    let kind: Kind
    let headers: [(name: String, value: String)]

    /// Case-insensitive header lookup (last value wins).
    func value(for name: String) -> String? {
        let lower = name.lowercased()
        return headers.last { $0.name.lowercased() == lower }?.value
    }
}

/// A fully parsed HTTP message and its size on the reassembled stream.
struct CompletedHTTPMessage {
    let head: HTTPHead
    let byteCount: Int
    /// The raw header lines (everything after the start line, up to but
    /// not including the blank line) — the `http.header` buffer.
    let headerBlock: [UInt8]
    /// The message body, captured up to the parser's inspect limit —
    /// the `http.request_body` / `http.response_body` buffer.
    let body: [UInt8]
    /// The full body hashed and type-sniffed for the files framework
    /// (covers the whole body, not just the inspect-limited `body`);
    /// nil when the message had no body.
    let file: FileInfo?
}

/// Incrementally parses one direction of an HTTP/1.x conversation.
///
/// Fed reassembled bytes (which may arrive split across any number of
/// calls), it returns one completed message at a time, buffering the
/// remainder. It deliberately stops after each completed message so the
/// caller can update correlation state (e.g. pop the request queue)
/// before the next message's body framing is decided — which is what
/// makes HEAD-response framing correct under pipelining.
///
/// Body framing follows RFC 7230 §3.3.3: HEAD responses and
/// 1xx/204/304 are bodiless; otherwise `Transfer-Encoding: chunked`,
/// then `Content-Length`, then (responses only) until connection close.
struct HTTPDirectionParser {
    enum Role { case request, response }

    private enum State {
        case head
        case length(remaining: Int)
        case chunkSize
        case chunkData(remaining: Int)
        case chunkDataCRLF
        case trailers
        case untilClose
    }

    private enum BodyPlan {
        case none
        case length(Int)
        case chunked
        case untilClose
    }

    private let role: Role
    /// Cap on body bytes retained for detection (Suricata's
    /// request/response-body-limit; the rest is still counted, not kept).
    private let bodyInspectLimit: Int
    private var bytes: [UInt8] = []
    private var state: State = .head
    private var pendingHead: HTTPHead?
    private var messageBytes = 0
    private var capturedHeaderBlock: [UInt8] = []
    private var capturedBody: [UInt8] = []
    /// Streams the full body through SHA-256/MD5 for the files framework
    /// (independent of the inspect-limited `capturedBody`). Only used for
    /// responses; requests leave it empty.
    private var fileHasher = FileHasher()
    private let hashesBody: Bool
    private var generator = SystemRandomNumberGenerator()

    init(role: Role, bodyInspectLimit: Int = 4096) {
        self.role = role
        self.bodyInspectLimit = bodyInspectLimit
        // Responses carry the downloaded files we hash for files.log.
        self.hashesBody = role == .response
    }

    /// Appends `data` and returns the next completed message, if one
    /// finished. Call repeatedly with empty data to drain pipelined
    /// messages. `requestMethod` is the method of the request this
    /// response answers (front of the pending queue); used only for
    /// response HEAD framing, ignored for requests.
    mutating func consume(_ data: Data, requestMethod: String?) -> CompletedHTTPMessage? {
        if !data.isEmpty {
            bytes.append(contentsOf: data)
        }
        return advance(requestMethod: requestMethod)
    }

    /// At connection close, completes an in-progress until-close
    /// response (whose body ends exactly at close).
    mutating func finishAtClose() -> CompletedHTTPMessage? {
        if case .untilClose = state, pendingHead != nil {
            return complete()
        }
        return nil
    }

    /// Discards buffered state after a reassembly gap: the byte stream
    /// can no longer be trusted to be message-aligned.
    mutating func reset() {
        bytes.removeAll()
        state = .head
        pendingHead = nil
        messageBytes = 0
        capturedHeaderBlock.removeAll()
        capturedBody.removeAll()
        fileHasher = FileHasher()
    }

    private mutating func advance(requestMethod: String?) -> CompletedHTTPMessage? {
        while true {
            switch state {
            case .head:
                guard let headerEnd = indexOfDoubleCRLF() else { return nil }
                let headBytes = Array(bytes[0..<headerEnd])
                consumeFront(headerEnd + 4)  // include the blank-line CRLFCRLF
                guard let head = parseHead(headBytes) else {
                    // Unrecognizable start line: give up on this stream.
                    reset()
                    return nil
                }
                pendingHead = head
                // The header lines are everything after the start line
                // (the `http.header` buffer).
                if let firstCRLF = firstCRLF(in: headBytes) {
                    capturedHeaderBlock = Array(headBytes[(firstCRLF + 2)...])
                }
                switch bodyPlan(for: head, requestMethod: requestMethod) {
                case .none:
                    return complete()
                case .length(let n):
                    state = n == 0 ? .head : .length(remaining: n)
                    if n == 0 { return complete() }
                case .chunked:
                    state = .chunkSize
                case .untilClose:
                    state = .untilClose
                }

            case .length(let remaining):
                let take = min(remaining, bytes.count)
                if take > 0 { consumeBody(take) }
                let left = remaining - take
                if left == 0 { return complete() }
                state = .length(remaining: left)
                return nil

            case .chunkSize:
                guard let lineEnd = indexOfCRLF() else { return nil }
                let line = String(decoding: bytes[0..<lineEnd], as: UTF8.self)
                consumeFront(lineEnd + 2)
                let sizeField = line.split(separator: ";").first.map(String.init) ?? line
                let size = Int(sizeField.trimmingCharacters(in: .whitespaces), radix: 16) ?? 0
                state = size == 0 ? .trailers : .chunkData(remaining: size)

            case .chunkData(let remaining):
                let take = min(remaining, bytes.count)
                if take > 0 { consumeBody(take) }
                let left = remaining - take
                if left > 0 { return nil }
                state = .chunkDataCRLF

            case .chunkDataCRLF:
                if bytes.count < 2 { return nil }
                consumeFront(2)  // trailing CRLF after chunk data
                state = .chunkSize

            case .trailers:
                guard let lineEnd = indexOfCRLF() else { return nil }
                let isBlankLine = lineEnd == 0
                consumeFront(lineEnd + 2)
                if isBlankLine { return complete() }
                // Otherwise it was a trailer header; keep reading.

            case .untilClose:
                if !bytes.isEmpty {
                    consumeBody(bytes.count)
                }
                return nil
            }
        }
    }

    private mutating func complete() -> CompletedHTTPMessage {
        let file = hashesBody
            ? fileHasher.finalize(fuid: FileUID.generate(using: &generator), source: "HTTP")
            : nil
        let message = CompletedHTTPMessage(
            head: pendingHead!,
            byteCount: messageBytes,
            headerBlock: capturedHeaderBlock,
            body: capturedBody,
            file: file
        )
        pendingHead = nil
        messageBytes = 0
        capturedHeaderBlock = []
        capturedBody = []
        fileHasher = FileHasher()
        state = .head
        return message
    }

    private mutating func consumeFront(_ count: Int) {
        messageBytes += count
        bytes.removeFirst(count)
    }

    /// Consumes `count` body bytes, retaining up to `bodyInspectLimit`
    /// of them for detection and counting the rest.
    private mutating func consumeBody(_ count: Int) {
        if capturedBody.count < bodyInspectLimit {
            let room = bodyInspectLimit - capturedBody.count
            capturedBody.append(contentsOf: bytes[0..<min(count, room)])
        }
        // Hash the whole body (not just the inspect-limited prefix) for
        // the files framework.
        if hashesBody { fileHasher.update(bytes[0..<count]) }
        consumeFront(count)
    }

    /// The index of the first CR-LF in `array`, or nil.
    private func firstCRLF(in array: [UInt8]) -> Int? {
        guard array.count >= 2 else { return nil }
        var i = 0
        while i < array.count - 1 {
            if array[i] == 13, array[i + 1] == 10 { return i }
            i += 1
        }
        return nil
    }

    private func bodyPlan(for head: HTTPHead, requestMethod: String?) -> BodyPlan {
        if role == .response {
            if requestMethod?.uppercased() == "HEAD" {
                return .none
            }
            if case let .response(_, status, _) = head.kind {
                if (100..<200).contains(status) || status == 204 || status == 304 {
                    return .none
                }
            }
        }
        if let te = head.value(for: "Transfer-Encoding")?.lowercased(),
           te.contains("chunked") {
            return .chunked
        }
        if let clField = head.value(for: "Content-Length"),
           let length = Int(clField.trimmingCharacters(in: .whitespaces)) {
            return length == 0 ? .none : .length(length)
        }
        return role == .request ? .none : .untilClose
    }

    private func parseHead(_ headBytes: [UInt8]) -> HTTPHead? {
        let text = String(decoding: headBytes, as: UTF8.self)
        var lines = text.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return nil }
        let startLine = lines.removeFirst()

        let headers: [(name: String, value: String)] = lines.compactMap { line in
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : (name, value)
        }

        let fields = startLine.split(separator: " ", maxSplits: 2).map(String.init)
        switch role {
        case .request:
            guard fields.count == 3 else { return nil }
            return HTTPHead(
                kind: .request(method: fields[0], target: fields[1], version: fields[2]),
                headers: headers
            )
        case .response:
            guard fields.count >= 2, let status = Int(fields[1]) else { return nil }
            let reason = fields.count == 3 ? fields[2] : ""
            return HTTPHead(
                kind: .response(version: fields[0], status: status, reason: reason),
                headers: headers
            )
        }
    }

    // CR = 13, LF = 10.
    private func indexOfCRLF() -> Int? {
        guard bytes.count >= 2 else { return nil }
        var i = 0
        while i < bytes.count - 1 {
            if bytes[i] == 13, bytes[i + 1] == 10 { return i }
            i += 1
        }
        return nil
    }

    private func indexOfDoubleCRLF() -> Int? {
        guard bytes.count >= 4 else { return nil }
        var i = 0
        while i < bytes.count - 3 {
            if bytes[i] == 13, bytes[i + 1] == 10, bytes[i + 2] == 13, bytes[i + 3] == 10 {
                return i
            }
            i += 1
        }
        return nil
    }
}
