import XCTest
@testable import SecureAgentMenubar

/// Regression: Notification Center used to pile up greyed-out banners for
/// alerts the operator had already dealt with — nothing ever withdrew a
/// delivered notification. The poll-time reconciliation must remove banners
/// for acknowledged flags and prune stale ones, while leaving fresh,
/// unacted banners (and the weekly digest) alone.
final class NotificationReconcileTests: XCTestCase {
    private let day: TimeInterval = 24 * 3600
    private let week: TimeInterval = 7 * 24 * 3600

    func testAcknowledgedAndStaleBannersLeaveFreshUnactedStay() {
        let now = Date()
        let delivered: [(id: String, date: Date)] = [
            (id: "flag-acked", date: now.addingTimeInterval(-3600)),       // acted on an hour ago
            (id: "flag-fresh", date: now.addingTimeInterval(-3600)),       // still unacted — KEEP
            (id: "flag-ancient", date: now.addingTimeInterval(-30 * day)), // unacted but 30d old — prune
        ]
        let remove = NotificationManager.identifiersToRemove(
            delivered: delivered, acknowledgedIDs: ["flag-acked"], maxAge: week, now: now)
        XCTAssertEqual(Set(remove), ["flag-acked", "flag-ancient"])
    }

    func testDigestBannersExpireByAgeOnly() {
        let now = Date()
        let delivered: [(id: String, date: Date)] = [
            (id: "secure-agent.digest.old", date: now.addingTimeInterval(-10 * day)),
            (id: "secure-agent.digest.new", date: now.addingTimeInterval(-day)),
        ]
        // Digests have no flag id, so acknowledgement can never match them;
        // age is their only expiry.
        let remove = NotificationManager.identifiersToRemove(
            delivered: delivered, acknowledgedIDs: [], maxAge: week, now: now)
        XCTAssertEqual(remove, ["secure-agent.digest.old"])
    }

    func testNothingToRemoveReturnsEmpty() {
        let now = Date()
        let delivered: [(id: String, date: Date)] = [
            (id: "flag-fresh", date: now.addingTimeInterval(-60)),
        ]
        let remove = NotificationManager.identifiersToRemove(
            delivered: delivered, acknowledgedIDs: [], maxAge: week, now: now)
        XCTAssertTrue(remove.isEmpty)
    }

    /// The poll runs once a second; reconciling must not. Same set within a
    /// minute: once. Changed set: again. Same set a minute later: again.
    func testSameSetWithinAMinuteReconcilesOnce() {
        let manager = NotificationManager()
        var now = Date(timeIntervalSince1970: 1_790_000_000)
        var runs = 0
        manager.clock = { now }
        manager.reconcileRunner = { _, _ in runs += 1 }

        manager.reconcileDeliveredNotifications(acknowledgedIDs: ["flag-a"])
        now += 1
        manager.reconcileDeliveredNotifications(acknowledgedIDs: ["flag-a"])
        XCTAssertEqual(runs, 1, "same set one second later")

        now += 1
        manager.reconcileDeliveredNotifications(acknowledgedIDs: ["flag-a", "flag-b"])
        XCTAssertEqual(runs, 2, "a newly acknowledged flag reconciles at once")

        now += 59
        manager.reconcileDeliveredNotifications(acknowledgedIDs: ["flag-a", "flag-b"])
        XCTAssertEqual(runs, 2, "same set 59 s later")

        now += 1
        manager.reconcileDeliveredNotifications(acknowledgedIDs: ["flag-a", "flag-b"])
        XCTAssertEqual(runs, 3, "same set a minute after the last run")
    }

    func testServedTitleIsNotDuplicatedInBodyAndUsesCanonicalHarnessNames() {
        let served = FlagModel(
            id: "f-opencode",
            rule: "proxy-secret-leak",
            severity: 3,
            ts: "",
            pid: 4242,
            agent: "opencode",
            evidence: [EvidenceItemModel(kind: "violation", label: "secret sent to evil.example.com")],
            title: "Secret leaving in agent traffic"
        )
        let text = NotificationManager.notificationText(for: served)
        XCTAssertEqual(text.title, "Secret leaving in agent traffic")
        XCTAssertNotEqual(text.body, text.title)
        XCTAssertFalse(text.body.contains("evil.example.com"))
        XCTAssertEqual(text.subtitle, "OpenCode · PID 4242")

        let claw = FlagModel(id: "f-claw", rule: "keychain-access", severity: 2, ts: "", pid: 99, agent: "openclaw", evidence: [])
        let clawText = NotificationManager.notificationText(for: claw)
        XCTAssertEqual(clawText.title, "keychain-access")
        XCTAssertEqual(clawText.body, "keychain access")
        XCTAssertEqual(clawText.subtitle, "OpenClaw · PID 99")

        let unverifiedInfo = ["pid": 99, "started_at": "2026-12-21T10:00:00Z", "agent": "openclaw"] as [String: Any]
        XCTAssertNil(NotificationManager.terminateTarget(from: unverifiedInfo))
        let target = NotificationManager.terminateTarget(from: ["pid": 99, "verified_started_at": "2026-12-21T10:00:00Z", "agent": "openclaw"])
        XCTAssertEqual(target?.title, "OpenClaw")
    }

    func testGuardResolutionBurstDeduplicationAndFormatting() {
        let manager = NotificationManager()
        var now = Date(timeIntervalSince1970: 1_790_000_000)
        manager.clock = { now }
        var delivered: [NotificationManager.GuardResolutionBanner] = []
        manager.guardResolutionDelivery = { delivered.append($0) }

        manager.sendGuardResolutionNotification(
            GuardResolutionNotice(reason: .timeout, agent: "claude", tool: "Read", ts: "2026-12-23T20:00:00Z")
        )
        now += 1
        manager.sendGuardResolutionNotification(
            GuardResolutionNotice(reason: .timeout, agent: "claude", tool: "Read", ts: "2026-12-23T20:00:01Z")
        )
        XCTAssertEqual(delivered.count, 1, "burst duplicates within 5s must be suppressed")
        XCTAssertEqual(delivered[0].body, "Blocked Read for Claude Code — no response before deadline.")

        now += 6
        manager.sendGuardResolutionNotification(
            GuardResolutionNotice(reason: .timeout, agent: "claude", tool: "Read", ts: "2026-12-23T20:00:07Z")
        )
        XCTAssertEqual(delivered.count, 2, "a fresh timeout after the burst window must notify")

        let keyedNotice = GuardResolutionNotice(eventID: "req-9", reason: .queueFull, agent: "codex", tool: "Bash", path: "api.example.com:8443")
        manager.sendGuardResolutionNotification(keyedNotice)
        now += 600
        manager.sendGuardResolutionNotification(keyedNotice)
        XCTAssertEqual(delivered.count, 3, "same event ID must remain deduplicated")
        XCTAssertEqual(delivered[2].title, "Approval queue full")
        XCTAssertEqual(delivered[2].body, "Blocked Bash for Codex — clear pending prompts in Secure Agent.")

        // Colons in non-file targets (host:port) survive detail parsing intact
        let parsed = GuardResolvedEvent.parse(from: #"{"detail":"timeout:claude:Bash:curl https://example.com:8443/hook"}"#)
        XCTAssertEqual(parsed?.reason, "timeout")
        XCTAssertEqual(parsed?.agent, "claude")
        XCTAssertEqual(parsed?.tool, "Bash")
        XCTAssertEqual(parsed?.path, "curl https://example.com:8443/hook")
    }
}
