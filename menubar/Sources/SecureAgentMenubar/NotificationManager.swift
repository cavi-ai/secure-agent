import Foundation
import os
import UserNotifications

public final class NotificationManager: NSObject, @unchecked Sendable {
    public static let shared = NotificationManager()

    public static let flagCategory = "secure-agent.flag"
    private static let reviewFlagCategory = "secure-agent.flag.review"
    public static let terminateAction = "secure-agent.terminate"
    public static let openAction = "secure-agent.open"
    private static let verifiedStartKey = "verified_started_at"

    /// The notification center needs an app bundle; a test runner or a bare
    /// executable has none, and the center throws.
    private var isSupported: Bool { Bundle.main.bundleURL.pathExtension == "app" }

    /// Internal (not private) so tests build an instance with their own
    /// clock and reconcile seam.
    override init() { super.init() }

    private let authState = OSAllocatedUnfairLock(initialState: (granted: false, resolved: false))

    /// Whether the user granted notification permission. When denied, security
    /// alerts would vanish silently — the app surfaces this state instead.
    public var authorizationGranted: Bool { authState.withLock { $0.granted } }
    /// Set after the first authorization query completes.
    public var authorizationResolved: Bool { authState.withLock { $0.resolved } }

    public func requestAuthorization() {
        guard isSupported else {
            print("[secure-agent-menubar] Unbundled process context; skipping notification auth.")
            return
        }
        registerCategories()
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge]) { granted, error in
            if let error = error {
                print("[secure-agent-menubar] Notification auth error: \(error)")
            }
            self.authState.withLock { state in
                state.granted = granted
                state.resolved = true
            }
            if !granted {
                NSLog("[secure-agent] WARNING: notification permission denied — security alerts will not be shown")
            }
        }
    }

    /// Register the actionable category once, so flag notifications carry inline
    /// "Terminate session…" and "Open console" buttons. Terminate brings the
    /// app forward to the popover confirmation; it never kills from the
    /// banner, and it needs an unlocked Mac.
    public func registerCategories() {
        guard isSupported else { return }
        let terminate = UNNotificationAction(identifier: Self.terminateAction, title: "Terminate session…",
                                             options: [.foreground, .authenticationRequired])
        let open = UNNotificationAction(identifier: Self.openAction, title: "Open console", options: [.foreground])
        let category = UNNotificationCategory(identifier: Self.flagCategory, actions: [terminate, open],
                                              intentIdentifiers: [], options: [])
        let reviewCategory = UNNotificationCategory(identifier: Self.reviewFlagCategory, actions: [open],
                                                    intentIdentifiers: [], options: [])
        UNUserNotificationCenter.current().setNotificationCategories([category, reviewCategory])
    }

    /// Strip anything path-like or host-like from evidence for the lock screen:
    /// notification bodies are visible without unlocking, so "anthropic-key
    /// detected in request body to logs.example.com" would leak posture detail
    /// to a shoulder-surfer. The full evidence is one click away in the console.
    static func redactedBody(for flag: FlagModel) -> String {
        if let served = flag.title, !served.isEmpty, served != flag.rule {
            return "Open the console to review."
        }
        return flag.rule.replacingOccurrences(of: "-", with: " ")
    }

    static func notificationText(for flag: FlagModel) -> (title: String, subtitle: String, body: String) {
        (title: Self.title(for: flag),
         subtitle: "\(AgentIdentity.displayName(flag.agent)) · PID \(flag.pid)",
         body: Self.redactedBody(for: flag))
    }

    /// A PID from a finding can be reused even within the same session tree.
    /// Only attach a start time if the process belongs to the finding's
    /// session and already existed when the finding was raised.
    static func userInfo(for flag: FlagModel, trees: [AgentTreeModel]) -> [String: Any] {
        var info: [String: Any] = ["pid": Int(flag.pid), "agent": flag.agent, "rule": flag.rule]
        guard flag.pid > 0, let sessionID = flag.sessionId, !sessionID.isEmpty,
              let findingTime = EventTime.parse(flag.ts),
              let tree = trees.first(where: { $0.root.sessionID == sessionID && !$0.root.isInfra }) else { return info }
        let process = tree.root.pid == flag.pid ? tree.root : tree.children.first { $0.pid == flag.pid }
        guard let process, !process.isInfra, let startedAt = process.startedAt,
              let processStart = EventTime.parse(startedAt), processStart < findingTime else { return info }
        info[Self.verifiedStartKey] = startedAt
        info["title"] = process.cardTitle
        return info
    }

    /// The termination a banner may ask the popover to confirm; nil unless
    /// both the PID and a verified start time are present. Banners from earlier
    /// app versions used a PID-only lookup and carry a different key.
    static func terminateTarget(from userInfo: [AnyHashable: Any]) -> TerminateTarget? {
        guard let pid = userInfo["pid"] as? Int, pid > 0, pid <= Int(Int32.max),
              let startedAt = userInfo[Self.verifiedStartKey] as? String, !startedAt.isEmpty else { return nil }
        let agent = (userInfo["agent"] as? String) ?? ""
        let title = (userInfo["title"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? AgentIdentity.displayName(agent)
        return TerminateTarget(pid: Int32(pid), startedAt: startedAt, title: title)
    }

    public func sendNotification(for flag: FlagModel, trees: [AgentTreeModel]) {
        guard isSupported else {
            print("[secure-agent-menubar] Alert [\(flag.rule)]: \(flag.evidence.map(\.displayText).joined(separator: ", "))")
            return
        }
        let text = Self.notificationText(for: flag)
        let content = UNMutableNotificationContent()
        content.title = text.title
        content.subtitle = text.subtitle
        content.body = text.body
        let info = Self.userInfo(for: flag, trees: trees)
        content.categoryIdentifier = info[Self.verifiedStartKey] == nil ? Self.reviewFlagCategory : Self.flagCategory
        content.userInfo = info
        content.interruptionLevel = flag.assessmentSeverity >= 3 ? .timeSensitive : .active
        content.sound = flag.assessmentSeverity >= 3 ? .defaultCritical : .default

        let request = UNNotificationRequest(identifier: flag.id, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error = error {
                // Not print(): an undelivered severity-3 alert is a security
                // signal, and a bundled GUI app has no stdout anyone reads.
                NSLog("[secure-agent] Failed to deliver notification: \(error.localizedDescription)")
            }
        }
    }

    public struct GuardResolutionBanner: Equatable, Sendable {
        public let identifier: String
        public let title: String
        public let subtitle: String?
        public let body: String
    }

    /// Test hook: receives the formatted banner instead of posting to
    /// UNUserNotificationCenter (which requires a bundled .app).
    var guardResolutionDelivery: ((GuardResolutionBanner) -> Void)?

    private let guardNoticeDedup = OSAllocatedUnfairLock(initialState: [String: Date]())
    private static let guardNoticeBurstWindow: TimeInterval = 5
    private static let guardNoticeIDWindow: TimeInterval = 300

    static func shortenedTarget(_ path: String?) -> String? {
        guard let trimmed = path?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else { return nil }
        let candidate: String
        if trimmed.hasPrefix("/") || trimmed.hasPrefix("~/") {
            let last = (trimmed as NSString).lastPathComponent
            candidate = last.isEmpty ? trimmed : last
        } else {
            candidate = trimmed
        }
        if candidate.count <= 48 { return candidate }
        return String(candidate.prefix(45)) + "…"
    }

    static func guardResolutionBanner(for notice: GuardResolutionNotice) -> GuardResolutionBanner {
        let agentLabel = notice.agent.isEmpty ? "an agent" : AgentIdentity.displayName(notice.agent)
        let toolLabel = notice.tool.isEmpty ? "tool access" : notice.tool
        let target = shortenedTarget(notice.path)
        let title: String
        let body: String
        switch notice.reason {
        case .timeout:
            title = "Approval timed out"
            if let target {
                body = "Blocked \(toolLabel) for \(agentLabel) (\(target)) — no response before deadline."
            } else {
                body = "Blocked \(toolLabel) for \(agentLabel) — no response before deadline."
            }
        case .queueFull:
            title = "Approval queue full"
            body = "Blocked \(toolLabel) for \(agentLabel) — clear pending prompts in Secure Agent."
        }
        let subtitle: String? = (notice.pid ?? 0) > 0 ? "\(agentLabel) · PID \(notice.pid!)" : nil
        let suffix = notice.eventID ?? notice.ts ?? UUID().uuidString
        let identifier = "secure-agent.guard-resolved.\(notice.reason.rawValue).\(suffix)"
        return GuardResolutionBanner(identifier: identifier, title: title, subtitle: subtitle, body: body)
    }

    private func shouldDeliverGuardResolution(_ notice: GuardResolutionNotice, now: Date) -> Bool {
        let key: String
        let window: TimeInterval
        if let eventID = notice.eventID, !eventID.isEmpty {
            key = "id:\(notice.reason.rawValue):\(eventID)"
            window = .infinity
        } else if let ts = notice.ts, !ts.isEmpty {
            key = "ts:\(notice.reason.rawValue):\(ts):\(notice.pid ?? 0):\(notice.sessionID ?? ""):\(notice.agent):\(notice.tool):\(notice.path ?? "")"
            window = Self.guardNoticeIDWindow
        } else {
            key = "sig:\(notice.reason.rawValue):\(notice.pid ?? 0):\(notice.sessionID ?? ""):\(notice.agent):\(notice.tool):\(notice.path ?? "")"
            window = Self.guardNoticeBurstWindow
        }
        return guardNoticeDedup.withLock { seen in
            if let previous = seen[key] {
                if window == .infinity || now.timeIntervalSince(previous) < window {
                    return false
                }
            }
            seen[key] = now
            if seen.count > 500 {
                let cutoff = now.addingTimeInterval(-Self.guardNoticeIDWindow)
                seen = seen.filter { $0.value > cutoff }
            }
            return true
        }
    }

    public func sendGuardResolutionNotification(_ notice: GuardResolutionNotice) {
        guard shouldDeliverGuardResolution(notice, now: clock()) else { return }
        let banner = Self.guardResolutionBanner(for: notice)
        if let guardResolutionDelivery {
            guardResolutionDelivery(banner)
            return
        }
        guard isSupported else {
            print("[secure-agent-menubar] Guard rejection [\(banner.title)]: \(banner.body)")
            return
        }
        let content = UNMutableNotificationContent()
        content.title = banner.title
        if let subtitle = banner.subtitle {
            content.subtitle = subtitle
        }
        content.body = banner.body
        content.interruptionLevel = .timeSensitive
        content.sound = .defaultCritical
        let request = UNNotificationRequest(identifier: banner.identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                NSLog("[secure-agent] Failed to deliver guard rejection notification: \(error.localizedDescription)")
            }
        }
    }

    public func sendResourceNotification(_ notice: ResourceInterventionNotice) {
        let action = (notice.action ?? notice.state).replacingOccurrences(of: "_", with: " ")
        if !isSupported {
            print("[secure-agent-menubar] Resource intervention [\(notice.sessionName)]: \(action)")
            return
        }
        let content = UNMutableNotificationContent()
        content.title = notice.error == nil ? "Agent resource intervention" : "Resource intervention failed"
        content.subtitle = AgentIdentity.displayName(notice.sessionName)
        content.body = notice.error == nil ? action.capitalized : "Open the console to review the failure."
        content.interruptionLevel = notice.error == nil ? .active : .timeSensitive
        content.sound = notice.error == nil ? .default : .defaultCritical
        let request = UNNotificationRequest(identifier: "secure-agent.resource.\(notice.sessionKey).\(UUID().uuidString)",
                                            content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                NSLog("[secure-agent] Failed to deliver resource notification: \(error.localizedDescription)")
            }
        }
    }

    /// Clock for the reconcile gate; tests inject their own.
    var clock: () -> Date = { Date() }
    /// The reconcile pass itself; tests replace it with a counter.
    lazy var reconcileRunner: (Set<String>, TimeInterval) -> Void = { [unowned self] ids, maxAge in
        self.reconcileNow(acknowledgedIDs: ids, maxAge: maxAge)
    }
    private var lastReconciledIDs: Set<String>?
    private var lastReconcileAt: Date?
    /// A poll with an unchanged acknowledged set reconciles at most this often.
    static let reconcileInterval: TimeInterval = 60

    /// Notification Center must track live posture, not accumulate grey
    /// history: banners whose flag the operator already acted on (dismissed
    /// in either UI, muted, or retro-acknowledged daemon-side — all converge
    /// to `acknowledged`) are withdrawn, and anything older than maxAge is
    /// pruned. Called on every poll; runs when the acknowledged set changed
    /// since the last run, else at most once a minute.
    public func reconcileDeliveredNotifications(acknowledgedIDs: Set<String>,
                                                maxAge: TimeInterval = 7 * 24 * 3600) {
        let now = clock()
        if acknowledgedIDs == lastReconciledIDs, let last = lastReconcileAt,
           now.timeIntervalSince(last) < Self.reconcileInterval {
            return
        }
        lastReconciledIDs = acknowledgedIDs
        lastReconcileAt = now
        reconcileRunner(acknowledgedIDs, maxAge)
    }

    private func reconcileNow(acknowledgedIDs: Set<String>, maxAge: TimeInterval) {
        // getDeliveredNotifications needs a real app bundle proxy — it throws
        // NSInternalInconsistencyException in the xctest host, where Bundle
        // lookups otherwise succeed (bundleURL ends in usr/bin, not .app).
        // Skip the whole path when we're not inside a real .app bundle.
        guard isSupported else { return }
        UNUserNotificationCenter.current().getDeliveredNotifications { notes in
            let pairs = notes.map { (id: $0.request.identifier, date: $0.date) }
            let remove = Self.identifiersToRemove(delivered: pairs, acknowledgedIDs: acknowledgedIDs,
                                                  maxAge: maxAge, now: Date())
            if !remove.isEmpty {
                UNUserNotificationCenter.current().removeDeliveredNotifications(withIdentifiers: remove)
            }
        }
    }

    /// Pure decision, unit-testable: which delivered identifiers leave the
    /// Center. A banner leaves when its flag is acknowledged (acted on — the
    /// whole point of dismissing) or when it's simply too old to be posture.
    static func identifiersToRemove(delivered: [(id: String, date: Date)],
                                    acknowledgedIDs: Set<String>,
                                    maxAge: TimeInterval, now: Date) -> [String] {
        delivered.compactMap { item in
            if acknowledgedIDs.contains(item.id) { return item.id }
            if now.timeIntervalSince(item.date) > maxAge { return item.id }
            return nil
        }
    }

    /// A setup step the user has to take in System Settings. One banner per
    /// identifier: a repeat replaces the earlier one.
    public func sendSetupNotification(_ title: String, identifier: String) {
        guard isSupported else {
            print("[secure-agent-menubar] Setup: \(title)")
            return
        }
        let content = UNMutableNotificationContent()
        content.title = title
        content.interruptionLevel = .active
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error {
                NSLog("[secure-agent] Failed to deliver setup notification: \(error.localizedDescription)")
            }
        }
    }

    /// Weekly digest banner: the scheduled proof the app is working. Plain
    /// counts only — no posture detail on a lock screen.
    public func sendWeeklyDigest(_ summary: String) {
        guard isSupported else {
            print("[secure-agent-menubar] Weekly digest: \(summary)")
            return
        }
        let content = UNMutableNotificationContent()
        content.title = "Secure Agent — this week"
        content.body = summary
        content.interruptionLevel = .active
        let request = UNNotificationRequest(
            identifier: "secure-agent.digest.\(UUID().uuidString)", content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { error in
            if let error = error {
                NSLog("[secure-agent] Failed to deliver digest: \(error.localizedDescription)")
            }
        }
    }

    /// The daemon-served rule title; the rule id when none is served.
    static func title(for flag: FlagModel) -> String {
        if let served = flag.title, !served.isEmpty { return served }
        return flag.rule
    }
}
