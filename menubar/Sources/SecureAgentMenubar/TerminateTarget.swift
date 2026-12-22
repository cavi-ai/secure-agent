import Foundation

/// A process the operator may terminate after confirming. `startedAt` is
/// required: the daemon compares it with the live process so a reused PID
/// is refused instead of killed.
public struct TerminateTarget: Equatable, Sendable {
    public let pid: Int32
    public let startedAt: String
    public let title: String

    public init(pid: Int32, startedAt: String, title: String) {
        self.pid = pid
        self.startedAt = startedAt
        self.title = title
    }
}
