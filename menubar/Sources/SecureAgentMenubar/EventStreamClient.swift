import Foundation
import Darwin

/// One parsed Server-Sent-Events frame (`event:` + `data:`). Comment lines
/// (`: ping` heartbeats) never surface as frames.
public struct SSEFrame: Equatable, Sendable {
    public let event: String
    public let data: String
}

/// Reasons a guard approval was rejected without an explicit operator decision.
public enum GuardRejectionReason: String, Equatable, Sendable {
    case timeout = "timeout"
    case queueFull = "queue-full"

    public init?(rawReason: String) {
        switch rawReason.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "timeout": self = .timeout
        case "queue-full", "queue_full": self = .queueFull
        default: return nil
        }
    }
}

/// User-visible notification payload emitted when a guard request is blocked
/// because the operator deadline expired or the pending queue overflowed.
public struct GuardResolutionNotice: Equatable, Sendable {
    public let eventID: String?
    public let reason: GuardRejectionReason
    public let agent: String
    public let tool: String
    public let path: String?
    public let ts: String?
    public let sessionID: String?
    public let pid: Int32?

    public init(eventID: String? = nil, reason: GuardRejectionReason, agent: String,
                tool: String, path: String? = nil, ts: String? = nil,
                sessionID: String? = nil, pid: Int32? = nil) {
        self.eventID = eventID
        self.reason = reason
        self.agent = agent
        self.tool = tool
        self.path = path
        self.ts = ts
        self.sessionID = sessionID
        self.pid = pid
    }
}

/// Parsed JSON body of a `guard-resolved` SSE frame. Accepts either structured
/// fields (`reason`, `agent`, `tool`, `path`) or the daemon's compact `detail`
/// encoding (`"<reason>:<agent>:<tool>:<path>"`).
public struct GuardResolvedEvent: Equatable, Sendable {
    public let id: String?
    public let reason: String?
    public let agent: String?
    public let tool: String?
    public let path: String?
    public let detail: String?
    public let ts: String?
    public let sessionID: String?
    public let pid: Int32?

    private struct Payload: Decodable {
        let id: String?
        let reason: String?
        let agent: String?
        let tool: String?
        let path: String?
        let detail: String?
        let ts: String?
        let sessionID: String?
        let pid: Int32?

        enum CodingKeys: String, CodingKey {
            case id, reason, agent, tool, path, detail, ts, pid
            case sessionID = "session_id"
        }
    }

    public static func parse(from data: String) -> GuardResolvedEvent? {
        guard let jsonData = data.data(using: .utf8),
              let raw = try? JSONDecoder().decode(Payload.self, from: jsonData) else {
            return nil
        }
        var parsedReason = nonEmpty(raw.reason)
        var parsedAgent = nonEmpty(raw.agent)
        var parsedTool = nonEmpty(raw.tool)
        var parsedPath = nonEmpty(raw.path)

        if let detail = nonEmpty(raw.detail) {
            let parts = detail.split(separator: ":", maxSplits: 3, omittingEmptySubsequences: false).map(String.init)
            if let head = parts.first, GuardRejectionReason(rawReason: head) != nil {
                if parsedReason == nil { parsedReason = head }
                if parts.count >= 2, parsedAgent == nil { parsedAgent = nonEmpty(parts[1]) }
                if parts.count >= 3, parsedTool == nil { parsedTool = nonEmpty(parts[2]) }
                if parts.count >= 4, parsedPath == nil { parsedPath = nonEmpty(parts[3]) }
            }
        }

        return GuardResolvedEvent(
            id: nonEmpty(raw.id),
            reason: parsedReason,
            agent: parsedAgent,
            tool: parsedTool,
            path: parsedPath,
            detail: nonEmpty(raw.detail),
            ts: nonEmpty(raw.ts),
            sessionID: nonEmpty(raw.sessionID),
            pid: raw.pid
        )
    }

    public var rejectionNotice: GuardResolutionNotice? {
        guard let reason, let kind = GuardRejectionReason(rawReason: reason) else { return nil }
        return GuardResolutionNotice(
            eventID: id,
            reason: kind,
            agent: agent ?? "",
            tool: tool ?? "",
            path: path,
            ts: ts,
            sessionID: sessionID,
            pid: pid
        )
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else { return nil }
        return trimmed
    }
}

/// Incremental SSE frame parser. Feed it arbitrary read() chunks; it returns
/// every frame completed by those bytes. A frame boundary is a blank line;
/// multi-line `data:` fields are joined with "\n" per RFC 9112 §9.2.6.
public struct SSEParser {
    private var buffer = Data()
    /// Defensive cap: a peer that never terminates a frame must not grow the
    /// buffer without bound. The daemon's frames are small JSON objects.
    private static let maxBufferedBytes = 1 << 20

    private static let lfSep = Data("\n\n".utf8)
    private static let crlfSep = Data("\r\n\r\n".utf8)

    public init() {}

    public mutating func append(_ chunk: Data) -> [SSEFrame] {
        buffer.append(chunk)
        if buffer.count > Self.maxBufferedBytes {
            buffer.removeAll(keepingCapacity: false)
            return []
        }
        var frames: [SSEFrame] = []
        while let range = Self.nextSeparatorRange(in: buffer) {
            let block = buffer.subdata(in: 0..<range.lowerBound)
            buffer.removeSubrange(0..<range.upperBound)
            if let frame = Self.parse(block) {
                frames.append(frame)
            }
        }
        return frames
    }

    private static func nextSeparatorRange(in data: Data) -> Range<Data.Index>? {
        let lf = data.range(of: lfSep)
        let crlf = data.range(of: crlfSep)
        switch (lf, crlf) {
        case let (.some(a), .some(b)):
            return a.lowerBound <= b.lowerBound ? a : b
        case let (.some(a), .none):
            return a
        case let (.none, .some(b)):
            return b
        case (.none, .none):
            return nil
        }
    }

    static func parse(_ block: Data) -> SSEFrame? {
        var event = "message"
        var dataLines: [String] = []
        for rawLine in block.split(separator: 0x0A, omittingEmptySubsequences: false) {
            let trimmed = rawLine.last == 0x0D ? rawLine.dropLast() : rawLine[...]
            guard let line = String(data: Data(trimmed), encoding: .utf8) else { continue }
            if line.hasPrefix(":") { continue } // comment / heartbeat
            if let v = line.dropPrefix("event:") {
                event = v
            } else if let v = line.dropPrefix("data:") {
                dataLines.append(v)
            }
        }
        guard !dataLines.isEmpty else { return nil }
        return SSEFrame(event: event, data: dataLines.joined(separator: "\n"))
    }
}

private extension String {
    /// SSE field syntax: "field:value" or "field: value" (one leading space
    /// is stripped per spec).
    func dropPrefix(_ field: String) -> String? {
        guard hasPrefix(field) else { return nil }
        var v = String(dropFirst(field.count))
        if v.hasPrefix(" ") { v.removeFirst() }
        return v
    }
}

/// The worker owns closing its socket. Cancellation shuts it down to unblock
/// reads without allowing the descriptor to be reused while the worker runs.
final class FDBox: @unchecked Sendable {
    private var lock = NSLock()
    private var fd: Int32 = -1
    private var cancelled = false

    @discardableResult
    func set(_ newFD: Int32) -> Bool {
        lock.lock()
        guard !cancelled, fd < 0 else {
            lock.unlock()
            Darwin.close(newFD)
            return false
        }
        fd = newFD
        lock.unlock()
        return true
    }

    func cancel() {
        lock.lock()
        cancelled = true
        if fd >= 0 { Darwin.shutdown(fd, SHUT_RDWR) }
        lock.unlock()
    }

    func checkCancellation() throws {
        lock.lock()
        let stopped = cancelled
        lock.unlock()
        if stopped { throw CancellationError() }
    }

    /// Called by the worker after its last socket operation.
    func close() {
        lock.lock()
        cancelled = true
        let old = fd
        fd = -1
        lock.unlock()
        if old >= 0 { Darwin.close(old) }
    }
}

public extension DaemonClient {

    /// Idle limit for the event stream. The daemon emits a heartbeat comment
    /// every 15s, so 45s of silence means the connection is dead even if the
    /// socket hasn't noticed.
    static let streamIdleTimeoutSeconds: Int = 45

    /// The delta types the menu bar acts on (AppState.streamRefresh). The
    /// daemon streams only these, opening with a "ready" frame.
    static let streamTypes = ["flag", "posture", "guard-prompt", "guard-resolved"]

    static var streamRequest: String {
        "GET /events/stream?types=\(streamTypes.joined(separator: ",")) HTTP/1.1\r\nHost: localhost\r\nAccept: text/event-stream\r\n\r\n"
    }

    /// Consume `/events/stream` until the stream ends, errors, or the task is
    /// cancelled. Each parsed frame is delivered to `onEvent` (called on the
    /// detached task's context; hop to MainActor in the handler as needed).
    ///
    /// Throws DaemonClientError on transport failure or non-2xx status — the
    /// caller owns reconnect/backoff policy. Cancellation shuts down the socket,
    /// which breaks the blocking read loop; the worker then closes it.
    func streamEvents(onEvent: @escaping @Sendable (SSEFrame) -> Void) async throws {
        let socketPath = self.socketPath
        let fdBox = FDBox()
        try await withTaskCancellationHandler {
            try await Task.detached {
                let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
                guard fd >= 0 else { throw DaemonClientError.transport("failed to create socket") }
                guard fdBox.set(fd) else { throw CancellationError() }
                defer { fdBox.close() }

                var noSignal: Int32 = 1
                setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal, socklen_t(MemoryLayout<Int32>.size))

                // Send/recv timeouts implement the idle watchdog: heartbeats reset recv.
                var tv = timeval(tv_sec: DaemonClient.streamIdleTimeoutSeconds, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
                var sndTv = timeval(tv_sec: DaemonClient.ioTimeoutSeconds, tv_usec: 0)
                setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sndTv, socklen_t(MemoryLayout<timeval>.size))

                var addr = sockaddr_un()
                addr.sun_family = sa_family_t(AF_UNIX)
                let pathBytes = socketPath.utf8CString
                guard pathBytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
                    throw DaemonClientError.transport("socket path too long")
                }
                pathBytes.withUnsafeBufferPointer { pathPtr in
                    withUnsafeMutableBytes(of: &addr.sun_path) { ptr in
                        ptr.copyBytes(from: UnsafeRawBufferPointer(pathPtr))
                    }
                }
                let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + pathBytes.count)
                try fdBox.checkCancellation()
                let flags = fcntl(fd, F_GETFL)
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
                let connRes = withUnsafePointer(to: &addr) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.connect(fd, $0, addrLen)
                    }
                }
                try fdBox.checkCancellation()
                if connRes != 0 {
                    guard errno == EINPROGRESS else {
                        throw DaemonClientError.transport("connect failed: \(String(cString: strerror(errno)))")
                    }
                    let deadline = DispatchTime.now().uptimeNanoseconds &+ UInt64(DaemonClient.ioTimeoutSeconds) * 1_000_000_000
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    while true {
                        try fdBox.checkCancellation()
                        let now = DispatchTime.now().uptimeNanoseconds
                        guard now < deadline else {
                            throw DaemonClientError.transport("connect timed out")
                        }
                        let remainingMs = Int32(min((deadline - now + 999_999) / 1_000_000, UInt64(Int32.max)))
                        let ready = Darwin.poll(&pfd, 1, remainingMs)
                        try fdBox.checkCancellation()
                        if ready > 0 { break }
                        if ready == 0 {
                            throw DaemonClientError.transport("connect timed out")
                        }
                        if errno == EINTR { continue }
                        throw DaemonClientError.transport("connect failed: \(String(cString: strerror(errno)))")
                    }
                    var soErr: Int32 = 0
                    var soLen = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &soLen)
                    guard soErr == 0 else {
                        throw DaemonClientError.transport("connect failed: \(String(cString: strerror(soErr)))")
                    }
                }
                _ = fcntl(fd, F_SETFL, flags)

                var reqData = Data(DaemonClient.streamRequest.utf8)
                try reqData.withUnsafeBytes { ptr in
                    var written = 0
                    while written < reqData.count {
                        let res = Darwin.write(fd, ptr.baseAddress! + written, reqData.count - written)
                        try fdBox.checkCancellation()
                        if res > 0 {
                            written += res
                        } else if res < 0 && errno == EINTR {
                            continue
                        } else if res < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                            throw DaemonClientError.transport("write timed out")
                        } else {
                            throw DaemonClientError.transport("write error: \(String(cString: strerror(errno)))")
                        }
                    }
                }
                reqData = Data()

                var parser = SSEParser()
                // Headers can split across reads; buffer until the terminator
                // before treating anything as stream data.
                var headerBuf = Data()
                var headersDone = false
                var dechunker = ChunkedBodyDechunker()
                var buffer = [UInt8](repeating: 0, count: 4096)
                while true {
                    let n = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
                    try fdBox.checkCancellation()
                    if n == 0 {
                        throw DaemonClientError.transport("stream closed by daemon")
                    }
                    if n < 0 {
                        if errno == EINTR { continue }
                        if errno == EAGAIN || errno == EWOULDBLOCK {
                            throw DaemonClientError.transport("stream idle timeout (no heartbeat)")
                        }
                        if errno == EBADF { throw CancellationError() } // cancelled
                        throw DaemonClientError.transport("read error: \(String(cString: strerror(errno)))")
                    }
                    let chunk = Data(buffer[0..<n])
                    if !headersDone {
                        headerBuf.append(chunk)
                        guard let headerEnd = headerBuf.range(of: Data("\r\n\r\n".utf8)) else {
                            if headerBuf.count > 64 * 1024 {
                                throw DaemonClientError.transport("headers never terminated")
                            }
                            continue
                        }
                        headersDone = true
                        let head = String(data: headerBuf.subdata(in: 0..<headerEnd.lowerBound), encoding: .utf8) ?? ""
                        guard head.hasPrefix("HTTP/1.1 200") else {
                            // Surface 503 etc. so the caller can fall back to polling.
                            let parts = head.split(separator: " ")
                            let code = parts.count >= 2 ? Int(parts[1]) ?? 0 : 0
                            throw DaemonClientError.http(code)
                        }
                        // Go's net/http chunk-encodes streaming responses over
                        // unix sockets (no Content-Length to imply identity
                        // framing). Feeding raw chunk bytes into the SSE
                        // parser corrupts every frame with hex-size lines and
                        // starves the client into an eternal reconnect loop —
                        // so the body goes through an incremental dechunker
                        // first, exactly like the JSON client's response path.
                        dechunker.isChunked = head.lowercased().contains("transfer-encoding:")
                            && head.lowercased().contains("chunked")
                        let rest = headerBuf.subdata(in: headerEnd.upperBound..<headerBuf.count)
                        if rest.isEmpty { continue }
                        let bodies = dechunker.append(rest)
                        if dechunker.framingError {
                            throw DaemonClientError.transport("malformed chunked SSE stream")
                        }
                        for body in bodies {
                            for frame in parser.append(body) { onEvent(frame) }
                        }
                        continue
                    }
                    let bodies = dechunker.append(chunk)
                    if dechunker.framingError {
                        throw DaemonClientError.transport("malformed chunked SSE stream")
                    }
                    for body in bodies {
                        for frame in parser.append(body) { onEvent(frame) }
                    }
                }
            }.value
        } onCancel: {
            fdBox.cancel()
        }
    }
}

/// Incremental chunked-transfer decoder for the SSE body: feed it arbitrary
/// read() chunks, it emits decoded body bytes. Tracks state across reads
/// (size line, payload, trailing CRLF) because chunk boundaries do NOT
/// align with read boundaries. Malformed framing sets `framingError` so live
/// streams treat it as a transport error rather than silently dropping data.
struct ChunkedBodyDechunker {
    /// False when the response wasn't chunk-encoded (pass through).
    var isChunked = false
    private(set) var framingError = false
    private var buffer = Data()
    private enum Phase { case sizeLine, payload, trailingCRLF, done }
    private var phase: Phase = .sizeLine
    private var remaining = 0

    mutating func append(_ data: Data) -> [Data] {
        guard isChunked else { return [data] }
        buffer.append(data)
        var out: [Data] = []
        while true {
            switch phase {
            case .done:
                // Trailer bytes after the 0-chunk: ignore until EOF.
                buffer.removeAll(keepingCapacity: true)
                return out
            case .sizeLine:
                guard let nl = buffer.range(of: Data("\r\n".utf8)) else {
                    if buffer.count > 32 { // hex size lines are tiny
                        framingError = true
                        buffer.removeAll(keepingCapacity: true)
                    }
                    return out
                }
                let hex = String(data: buffer.subdata(in: 0..<nl.lowerBound), encoding: .utf8) ?? ""
                buffer.removeSubrange(0..<nl.upperBound)
                let size = Int(hex.split(separator: ";").first.map(String.init) ?? "", radix: 16) ?? -1
                guard size >= 0 else {
                    // Malformed framing: flag error and reset buffer/state.
                    framingError = true
                    buffer.removeAll(keepingCapacity: false)
                    phase = .sizeLine
                    remaining = 0
                    return out
                }
                if size == 0 {
                    phase = .done
                    continue
                }
                remaining = size
                phase = .payload
            case .payload:
                guard !buffer.isEmpty else { return out }
                let take = min(remaining, buffer.count)
                out.append(buffer.subdata(in: 0..<take))
                buffer.removeSubrange(0..<take)
                remaining -= take
                if remaining == 0 {
                    phase = .trailingCRLF
                }
            case .trailingCRLF:
                if buffer.count >= 2 {
                    guard buffer.starts(with: Data("\r\n".utf8)) else {
                        framingError = true
                        buffer.removeAll(keepingCapacity: false)
                        phase = .sizeLine
                        remaining = 0
                        return out
                    }
                    buffer.removeSubrange(0..<2)
                    phase = .sizeLine
                } else if !buffer.isEmpty {
                    // Might be a split CRLF; wait for the second byte.
                    return out
                } else {
                    return out
                }
            }
        }
    }
}
