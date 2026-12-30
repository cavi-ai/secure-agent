import AppKit
import UserNotifications
import XCTest
@testable import SecureAgentMenubar

/// The status item must tell the truth about the daemon, and a banner must
/// never terminate a process on its own.
@MainActor
final class StatusPresentationTests: XCTestCase {

    // MARK: presentation

    func testDisconnectedNeverShowsProtectedWhateverElseIsTrue() {
        for paused in [false, true] {
            for attention in [false, true] {
                for agents in [nil, 0, 3] as [Int?] {
                    let p = StatusPresentation.make(connected: false, isPaused: paused,
                                                    needsAttention: attention, activeAgents: agents)
                    XCTAssertEqual(p.glyph, .disconnected)
                    XCTAssertEqual(p.tone, .neutral)
                    XCTAssertEqual(p.count, "")
                    XCTAssertEqual(p.label, "Secure Agent — disconnected")
                    XCTAssertFalse(p.label.contains("protected"))
                }
            }
        }
    }

    func testLabelFollowsStateInPriorityOrder() {
        XCTAssertEqual(StatusPresentation.make(connected: true, isPaused: true, needsAttention: true, activeAgents: 2).label,
                       "Secure Agent — paused")
        XCTAssertEqual(StatusPresentation.make(connected: true, isPaused: false, needsAttention: true, activeAgents: 2).label,
                       "Secure Agent — needs your attention")
        XCTAssertEqual(StatusPresentation.make(connected: true, isPaused: false, needsAttention: false, activeAgents: 1).label,
                       "Secure Agent — 1 agent monitored")
        let many = StatusPresentation.make(connected: true, isPaused: false, needsAttention: false, activeAgents: 4)
        XCTAssertEqual(many.label, "Secure Agent — 4 agents monitored")
        XCTAssertEqual(many.count, " 4")
        XCTAssertEqual(StatusPresentation.make(connected: true, isPaused: false, needsAttention: false, activeAgents: 0).label,
                       "Secure Agent — protected")
    }

    /// A launch before the first poll, and a daemon that stops answering,
    /// both leave the real status item in the disconnected state.
    func testStatusItemShowsDisconnectedAfterDaemonLoss() async throws {
        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        let delegate = AppDelegate(state: state)
        let item = try XCTUnwrap(delegate.makeStatusItem())
        defer { NSStatusBar.system.removeStatusItem(item) }
        let button = try XCTUnwrap(item.button)
        XCTAssertEqual(button.accessibilityLabel(), "Secure Agent — disconnected")

        await state.performFetch()
        delegate.applyStatusIcon(to: button)
        XCTAssertEqual(button.accessibilityLabel(), "Secure Agent — 1 agent monitored")
        XCTAssertEqual(button.title, " 1")

        stub.statusError = DaemonClientError.transport("gone")
        await state.performFetch()
        await state.performFetch()
        XCTAssertFalse(state.connected)
        delegate.applyStatusIcon(to: button)
        XCTAssertEqual(button.accessibilityLabel(), "Secure Agent — disconnected")
        XCTAssertEqual(button.toolTip, "Secure Agent — disconnected")
        XCTAssertEqual(button.title, "", "no agent count while disconnected")
        let gray = AppDelegate.statusIcon("shield.slash", foreground: .systemGray, detail: .white)
        XCTAssertTrue(button.image === gray, "disconnected must draw the gray slashed shield")
    }

    func testFlashBadgeRestoresAgentCount() async throws {
        let stub = StubDaemonClient()
        stub.status = StatusResponse(running: true, uptime: "1m", activeAgents: 2, agents: [],
                                     proxyEnabled: false, proxyPort: 0, uninspectedEgress: 0, firewallStats: nil)
        let state = AppState(client: stub)
        await state.performFetch()
        let delegate = AppDelegate(state: state)
        let item = try XCTUnwrap(delegate.makeStatusItem())
        defer { NSStatusBar.system.removeStatusItem(item) }
        let button = try XCTUnwrap(item.button)
        XCTAssertEqual(button.title, " 2")
        delegate.badgeFlashOn = true
        delegate.applyStatusIcon(to: button)
        XCTAssertEqual(button.title, " !")
        delegate.badgeFlashOn = false
        delegate.applyStatusIcon(to: button)
        XCTAssertEqual(button.title, " 2", "the count must come back after the pulse")
    }

    // MARK: notification terminate

    private func flag(pid: Int32, sessionID: String? = "session-1") -> FlagModel {
        FlagModel(id: "f1", rule: "proxy-secret-leak", severity: 3, ts: "2026-12-21T10:01:00Z", pid: pid,
                  agent: "claude", evidence: [EvidenceItemModel(kind: "violation", label: "e")], sessionId: sessionID)
    }

    private func settle() async {
        for _ in 0..<20 { await Task.yield() }
        try? await Task.sleep(nanoseconds: 50_000_000)
    }

    func testBannerWithoutProcessIdentityHasNoTerminateTarget() {
        let info = NotificationManager.userInfo(for: flag(pid: 4242), trees: [])
        XCTAssertNil(NotificationManager.terminateTarget(from: info))
    }

    func testTerminateFromBannerWaitsForConfirmationAndCarriesStartTime() async throws {
        let stub = StubDaemonClient()
        let process = AgentSummaryModel(pid: 4242, name: "claude", cwd: "/work/repo",
                                        startedAt: "2026-12-21T10:00:00Z")
        let root = AgentSummaryModel(pid: 42, name: "claude", sessionID: "session-1")
        let trees = [AgentTreeModel(root: root, children: [process])]
        stub.status = StatusResponse(running: true, uptime: "1m", activeAgents: 1, agents: [process],
                                     trees: trees, proxyEnabled: false, proxyPort: 0, uninspectedEgress: 0, firewallStats: nil)
        let state = AppState(client: stub)
        await state.performFetch()
        let delegate = AppDelegate(state: state)
        let info = NotificationManager.userInfo(for: flag(pid: 4242), trees: trees)
        let target = try XCTUnwrap(NotificationManager.terminateTarget(from: info))
        delegate.handleNotificationAction(NotificationManager.terminateAction, target: target)
        await settle()
        XCTAssertTrue(stub.killCalls.isEmpty, "the banner only asks; the popover confirms")
        XCTAssertEqual(state.terminateConfirmation, TerminateTarget(pid: 4242, startedAt: "2026-12-21T10:00:00Z", title: "repo"))

        let anotherTarget = TerminateTarget(pid: 4243, startedAt: "2026-12-21T10:00:00Z", title: "other")
        state.requestTerminate(anotherTarget)
        state.confirmTerminate(anotherTarget)
        await settle()
        XCTAssertTrue(stub.killCalls.isEmpty)
        XCTAssertEqual(state.terminateConfirmation, target)

        state.confirmTerminate(target)
        await settle()
        XCTAssertEqual(stub.killCalls.count, 1)
        XCTAssertEqual(stub.killCalls.first?.pid, 4242)
        XCTAssertEqual(stub.killCalls.first?.startedAt, "2026-12-21T10:00:00Z")
    }

    func testStartTimeOfADifferentProcessIsNotAttached() {
        let differentPID = AgentSummaryModel(pid: 7, name: "claude", startedAt: "2026-12-21T09:00:00Z", sessionID: "session-1")
        let differentSession = AgentSummaryModel(pid: 4242, name: "claude", startedAt: "2026-12-21T09:00:00Z", sessionID: "session-2")
        let reusedPID = AgentSummaryModel(pid: 4242, name: "claude", startedAt: "2026-12-21T10:02:00Z", sessionID: "session-1")
        for process in [differentPID, differentSession, reusedPID] {
            let info = NotificationManager.userInfo(for: flag(pid: 4242), trees: [AgentTreeModel(root: process)])
            XCTAssertNil(NotificationManager.terminateTarget(from: info))
        }

        let process = AgentSummaryModel(pid: 4242, name: "claude", startedAt: "2026-12-21T09:00:00Z", sessionID: "session-1")
        let info = NotificationManager.userInfo(for: flag(pid: 4242, sessionID: nil), trees: [AgentTreeModel(root: process)])
        XCTAssertNil(NotificationManager.terminateTarget(from: info))
    }

    func testTerminateRequestIsDroppedWhileDisconnected() {
        let state = AppState(client: StubDaemonClient())
        state.requestTerminate(TerminateTarget(pid: 1, startedAt: "t", title: "x"))
        XCTAssertNil(state.terminateConfirmation)
    }

    func testStatusIconUsesTemplateForNormalAndPausedAndColorForAttentionAndDisconnected() async throws {
        XCTAssertFalse(StatusPresentation.make(connected: false, isPaused: false, needsAttention: false, activeAgents: 0).isTemplate)
        XCTAssertTrue(StatusPresentation.make(connected: true, isPaused: true, needsAttention: false, activeAgents: 0).isTemplate)
        XCTAssertFalse(StatusPresentation.make(connected: true, isPaused: false, needsAttention: true, activeAgents: 1).isTemplate)
        XCTAssertTrue(StatusPresentation.make(connected: true, isPaused: false, needsAttention: false, activeAgents: 0).isTemplate)
        XCTAssertTrue(StatusPresentation.make(connected: true, isPaused: false, needsAttention: false, activeAgents: 2).isTemplate)

        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        let delegate = AppDelegate(state: state)
        let item = try XCTUnwrap(delegate.makeStatusItem())
        defer { NSStatusBar.system.removeStatusItem(item) }
        let button = try XCTUnwrap(item.button)

        // Disconnected at launch -> non-template.
        XCTAssertFalse(try XCTUnwrap(button.image).isTemplate)

        // Connected normal -> template with transparent inner checkmark cutout.
        await state.performFetch()
        delegate.applyStatusIcon(to: button)
        let normalImage = try XCTUnwrap(button.image)
        XCTAssertTrue(normalImage.isTemplate)
        let normalBitmap = try XCTUnwrap(normalImage.representations.compactMap { $0 as? NSBitmapImageRep }.first)
        XCTAssertEqual(normalBitmap.colorAt(x: 18, y: 18)?.alphaComponent ?? 1, 0, accuracy: 0.05,
                       "template shield must punch out the inner mark so macOS doesn't render a solid blob")

        // Paused -> template.
        state.isPaused = true
        delegate.applyStatusIcon(to: button)
        XCTAssertTrue(try XCTUnwrap(button.image).isTemplate)

        // Attention -> non-template semantic color.
        state.isPaused = false
        state.seedPostureForTesting(PostureModel(state: "attention", needsYou: 1, summary: "Needs a look", connected: true))
        XCTAssertTrue(state.needsAttention)
        delegate.applyStatusIcon(to: button)
        XCTAssertFalse(try XCTUnwrap(button.image).isTemplate)
    }
}
