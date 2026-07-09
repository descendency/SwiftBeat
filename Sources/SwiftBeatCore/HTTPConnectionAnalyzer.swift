import Foundation

/// Per-connection HTTP/1.x analyzer.
///
/// Client→server bytes feed a request parser, server→client bytes feed
/// a response parser, and a FIFO queue pairs each response with the
/// oldest unanswered request (correct for HTTP/1.1, which serves
/// responses in request order, including pipelining). Emits the shared
/// `TransactionEvent` schema.
public struct HTTPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [80, 8080, 8000, 8888]

    /// The opening bytes start with an HTTP method token followed by a
    /// space (a request line).
    public static func matchesContent(_ data: Data) -> Bool {
        let methods = ["GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "]
        let prefix = String(decoding: data.prefix(8), as: UTF8.self)
        return methods.contains { prefix.hasPrefix($0) }
    }

    private struct PendingRequest {
        let method: String
        let target: String
        let host: String?
        let userAgent: String?
        let cookie: String?
        let headerBlock: [UInt8]
        let body: [UInt8]
        let requestTime: Duration
        let bytes: Int
    }

    private let id: TCPConnectionID
    private var requestParser = HTTPDirectionParser(role: .request)
    private var responseParser = HTTPDirectionParser(role: .response)
    private var pending: [PendingRequest] = []

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    /// Requests awaiting a response on this connection.
    public var pendingRequestCount: Int { pending.count }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [TransactionEvent] {
        switch event {
        case .data(.clientToServer, let data):
            ingestRequests(data, at: now)
            return []
        case .data(.serverToClient, let data):
            return ingestResponses(data, at: now)
        case .gap(.clientToServer, _):
            requestParser.reset()
            return []
        case .gap(.serverToClient, _):
            responseParser.reset()
            return []
        case .closed:
            return finish(at: now)
        }
    }

    private mutating func ingestRequests(_ data: Data, at now: Duration) {
        var input = data
        while let message = requestParser.consume(input, requestMethod: nil) {
            input = Data()
            guard case let .request(method, target, _) = message.head.kind else { continue }
            pending.append(PendingRequest(
                method: method,
                target: target,
                host: message.head.value(for: "host"),
                userAgent: message.head.value(for: "user-agent"),
                cookie: message.head.value(for: "cookie"),
                headerBlock: message.headerBlock,
                body: message.body,
                requestTime: now,
                bytes: message.byteCount
            ))
        }
    }

    private mutating func ingestResponses(_ data: Data, at now: Duration) -> [TransactionEvent] {
        var events: [TransactionEvent] = []
        var input = data
        while let message = responseParser.consume(input, requestMethod: pending.first?.method) {
            input = Data()
            if let event = pairResponse(message, at: now) {
                events.append(event)
            }
        }
        return events
    }

    private mutating func finish(at now: Duration) -> [TransactionEvent] {
        var events: [TransactionEvent] = []
        if let message = responseParser.finishAtClose(),
           let event = pairResponse(message, at: now) {
            events.append(event)
        }
        for request in pending {
            events.append(TransactionEvent(
                type: "http",
                transport: "tcp",
                client: id.client,
                server: id.server,
                startSeconds: request.requestTime.secondsDouble,
                durationMilliseconds: nil,
                status: .unanswered,
                query: "\(request.method) \(request.target)",
                response: nil,
                bytesOut: request.bytes,
                bytesIn: 0,
                inspectionFields: fields(for: request)
            ))
        }
        pending.removeAll()
        return events
    }

    /// Detection buffers derived from a request.
    private func fields(for request: PendingRequest) -> [TransactionField: [UInt8]] {
        var fields: [TransactionField: [UInt8]] = [
            .httpMethod: Array(request.method.utf8),
            .httpUri: Array(request.target.utf8),
        ]
        if let host = request.host { fields[.httpHost] = Array(host.utf8) }
        if let userAgent = request.userAgent { fields[.httpUserAgent] = Array(userAgent.utf8) }
        if let cookie = request.cookie { fields[.httpCookie] = Array(cookie.utf8) }
        if !request.headerBlock.isEmpty { fields[.httpHeader] = request.headerBlock }
        if !request.body.isEmpty { fields[.httpRequestBody] = request.body }
        return fields
    }

    private mutating func pairResponse(
        _ message: CompletedHTTPMessage,
        at now: Duration
    ) -> TransactionEvent? {
        guard case let .response(_, status, reason) = message.head.kind else { return nil }
        let responseText = reason.isEmpty ? "\(status)" : "\(status) \(reason)"

        if pending.isEmpty {
            return TransactionEvent(
                type: "http",
                transport: "tcp",
                client: id.client,
                server: id.server,
                startSeconds: now.secondsDouble,
                durationMilliseconds: nil,
                status: .unmatched,
                query: nil,
                response: responseText,
                bytesOut: 0,
                bytesIn: message.byteCount
            )
        }

        let request = pending.removeFirst()
        var inspectionFields = fields(for: request)
        inspectionFields[.httpStatus] = Array("\(status)".utf8)
        if !message.body.isEmpty { inspectionFields[.httpResponseBody] = message.body }
        var event = TransactionEvent(
            type: "http",
            transport: "tcp",
            client: id.client,
            server: id.server,
            startSeconds: request.requestTime.secondsDouble,
            durationMilliseconds: (now - request.requestTime).secondsDouble * 1000,
            status: status >= 400 ? .error : .ok,
            query: "\(request.method) \(request.target)",
            response: responseText,
            bytesOut: request.bytes,
            bytesIn: message.byteCount,
            inspectionFields: inspectionFields
        )
        event.file = message.file
        return event
    }
}
