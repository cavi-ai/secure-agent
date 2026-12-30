import XCTest
@testable import SecureAgentMenubar

/// Stub DaemonClient: programmable responses, no socket.
final class StubDaemonClient: DaemonClientProtocol, @unchecked Sendable {
    var socketPath: String = "/tmp/secure-agent-test.sock"
    var status = StatusResponse(running: true, uptime: "1m", activeAgents: 1, agents: [],
                                proxyEnabled: false, proxyPort: 0, uninspectedEgress: 0,
                                firewallStats: nil)
    var sectionDelayNanoseconds: UInt64 = 0
    private(set) var maxConcurrentFetches = 0
    private var activeFetches = 0
    var flags: [FlagModel] = []
    var pending: [GuardPending] = []
    var statusError: Error?
    var flagsError: Error?
    var guardError: Error?
	var incidents: [IncidentReportModel] = []
	var incidentsError: Error?
	var postureError: Error?
	var resourcesError: Error?
	var rules: [GuardRuleModel] = []
	var rulesError: Error?
	var notifyRulesError: Error?
    var resources = ResourceSnapshotModel(host: nil)

    private func trackConcurrency() async {
        guard sectionDelayNanoseconds > 0 else { return }
        activeFetches += 1
        maxConcurrentFetches = max(maxConcurrentFetches, activeFetches)
        defer { activeFetches -= 1 }
        try? await Task.sleep(nanoseconds: sectionDelayNanoseconds)
    }

    func fetchStatus() async throws -> StatusResponse {
        await trackConcurrency()
        if let statusError { throw statusError }
        return status
    }
    func fetchResources() async throws -> ResourceSnapshotModel {
        await trackConcurrency()
		if let resourcesError { throw resourcesError }
		return resources
	}
    var fetchFlagsCalls = 0
    func fetchFlags(limit: Int) async throws -> [FlagModel] {
        await trackConcurrency()
        fetchFlagsCalls += 1
        if let flagsError { throw flagsError }
        return flags
    }
    func fetchIncidents(limit: Int) async throws -> [IncidentReportModel] {
		if let incidentsError { throw incidentsError }
		return incidents
	}
    var posture = PostureModel(state: "all-clear", needsYou: 0, summary: "", connected: true)
    func fetchPosture() async throws -> PostureModel {
		if let postureError { throw postureError }
		return posture
	}
    func retriageFlag(id: String) async throws { }
    var acknowledgedFlagIDs: [String] = []
    var acknowledgeError: Error?
    func acknowledgeFlag(id: String) async throws {
        if let acknowledgeError { throw acknowledgeError }
        acknowledgedFlagIDs.append(id)
        // Mirrors the real daemon closing the loop: the next /flags read
        // shows the flag acknowledged.
        flags = flags.map { $0.id == id ? $0.acknowledgedCopy() : $0 }
    }
    func fetchGuardPathAllows() async throws -> [GuardPathAllowModel] { [] }
    func deleteGuardPathAllow(agent: String, ruleID: String, path: String) async throws { }
    func fetchMutes() async throws -> [(rule: String, host: String, agent: String?, title: String?)] { [] }
    func muteRemove(rule: String, host: String, agent: String?) async throws { }
    var notifyRules = NotifyRulesResponse.fallback
    var setNotifyRuleCalls: [(rule: String, notify: Bool?)] = []
    func fetchNotifyRules() async throws -> NotifyRulesResponse {
		if let notifyRulesError { throw notifyRulesError }
		return notifyRules
	}
    func setNotifyRule(rule: String, notify: Bool?) async throws {
        setNotifyRuleCalls.append((rule, notify))
    }
    func fetchGuardRules() async throws -> [GuardRuleModel] {
		if let rulesError { throw rulesError }
		return rules
	}
    var fetchGuardPendingCalls = 0
    func fetchGuardPending() async throws -> [GuardPending] {
        fetchGuardPendingCalls += 1
        if let guardError { throw guardError }
        return pending
    }
    var resolveGuardError: Error?
    var guardResolveCalls: [GuardResolveRequest] = []
    func resolveGuard(_ req: GuardResolveRequest) async throws -> GuardResolveReceipt? {
        guardResolveCalls.append(req)
        if let resolveGuardError { throw resolveGuardError }
        return nil
    }
    private(set) var killCalls: [(pid: Int32, startedAt: String?)] = []
    func killProcess(pid: Int32, startedAt: String?) async throws -> Bool {
        killCalls.append((pid, startedAt))
        return true
    }
    func deleteGuardRule(agent: String, ruleID: String) async throws {}
    var setFirewallModeCalls: [(rule: String, mode: String)] = []
    var refusedFirewallRules: Set<String> = []
    func setFirewallMode(rule: String, mode: String) async throws {
        setFirewallModeCalls.append((rule, mode))
        if refusedFirewallRules.contains(rule) { throw URLError(.badServerResponse) }
    }
    func promoteFirewallType(_ secretType: String, mode: String) async throws {}
    var routing = RoutingInfo(ready: false, reason: "test", env: nil, bashEnvPath: nil, tunnelEnv: nil)
    var doctorReport = DaemonDoctorReportModel(checks: [])
    func fetchDoctor() async throws -> DaemonDoctorReportModel { doctorReport }
    func markLossSeen() async throws {}
    func startCoverageProbe(harness: String) async throws -> CoverageProbeChallengeModel {
        CoverageProbeChallengeModel(id: "test-probe", harness: harness, hookPath: "")
    }
    func finishCoverageProbe(id: String, passed: Bool) async throws -> CoverageProbeReceiptModel {
        CoverageProbeReceiptModel(harness: "claude", state: passed ? "passed" : "failed")
    }
    func fetchRouting() async throws -> RoutingInfo { routing }
    func registerSecrets() async throws -> [String] { [] }
    var advisorDiscovery = AdvisorDiscovery(servers: [], managedModels: [])
    func fetchAdvisorDiscover() async throws -> AdvisorDiscovery {
        advisorDiscovery
    }
    func fetchRollup(hours: Int) async throws -> [RollupPointModel] { [] }
    func fetchAudit(limit: Int) async throws -> [AuditEntryModel] { [] }
    func streamEvents(onEvent: @escaping @Sendable (SSEFrame) -> Void) async throws {
        try await Task.sleep(nanoseconds: 60_000_000_000) // tests don't drive SSE
    }
    var performed: [FlagExplainAction] = []
    var performError: Error?
    func perform(_ action: FlagExplainAction) async throws {
        if let performError { throw performError }
        performed.append(action)
    }
}

@MainActor
final class AppStateTests: XCTestCase {
    /// The poll slows to an uptime check while the stream delivers frames,
    /// even when the poll connected first, and returns to 1 Hz when the
    /// stream drops.
    func testPollCadenceFollowsStreamHealth() async throws {
        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        await state.performFetch() // the poll connects first
        state.handleStreamEvent(SSEFrame(event: "event", data: "{}"))
        var calls = stub.fetchGuardPendingCalls
        try await Task.sleep(nanoseconds: 3_200_000_000)
        XCTAssertEqual(stub.fetchGuardPendingCalls, calls, "the 1 Hz poll kept running beside a live stream")
        XCTAssertEqual(state.pollInterval, 30)
        state.streamDidFail()
        calls = stub.fetchGuardPendingCalls
        try await Task.sleep(nanoseconds: 2_500_000_000)
        XCTAssertGreaterThanOrEqual(stub.fetchGuardPendingCalls - calls, 2, "no 1 Hz poll after the stream dropped")
        XCTAssertEqual(state.pollInterval, 1)
    }

    func testFailedStreamRefreshStillFetchesGuardDecisions() async {
        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        await state.performFetch()
        let calls = stub.fetchGuardPendingCalls
        stub.postureError = DaemonClientError.transport("fixture unavailable")
        await state.lightRefresh([.posture, .guardPending])
        XCTAssertEqual(stub.fetchGuardPendingCalls, calls + 1)
        XCTAssertEqual(state.posture?.state, "all-clear")
        XCTAssertTrue(state.staleSections.contains("Posture"))
        XCTAssertTrue(state.needsAttention)
        stub.postureError = nil
        stub.flagsError = DaemonClientError.transport("fixture unavailable")
        await state.lightRefresh([.flags, .guardPending])
        XCTAssertEqual(stub.fetchGuardPendingCalls, calls + 2)
        XCTAssertEqual(state.staleSections, ["Findings", "Posture"])
        stub.postureError = nil
        await state.lightRefresh([.posture])
        XCTAssertEqual(state.staleSections, ["Findings"])
        XCTAssertTrue(state.needsAttention, "posture recovery cannot clear a findings failure")
        stub.flagsError = nil
        await state.lightRefresh([.flags])
        XCTAssertTrue(state.staleSections.isEmpty)
        XCTAssertNil(state.staleDataWarning)
        XCTAssertNil(state.lastError)
        XCTAssertFalse(state.needsAttention)
    }

	func testPartialRefreshKeepsLastKnownDataAndShowsFailure() async {
		let stub = StubDaemonClient()
		stub.incidents = [IncidentReportModel(id: "i1", flagId: "f1", pid: 10, agent: "claude", timestamp: "", rule: "r", summary: "Review required", risk: "HIGH", touchedFiles: [], connections: [], rotateList: [])]
		stub.notifyRules = NotifyRulesResponse(defaultMinSeverity: 2, overrides: ["r": false])
		stub.rules = [GuardRuleModel(agent: "claude", ruleID: "r", decision: "deny", source: "operator", createdAt: "")]
		let state = AppState(client: stub)
		await state.performFetch()
		stub.incidentsError = DaemonClientError.transport("fixture unavailable")
		stub.resourcesError = DaemonClientError.transport("fixture unavailable")
		stub.rulesError = DaemonClientError.transport("fixture unavailable")
		stub.notifyRulesError = DaemonClientError.transport("fixture unavailable")
		await state.performFetch()
		XCTAssertEqual(state.incidents.map(\.id), ["i1"], "failure must not erase incidents")
		XCTAssertNotNil(state.resources, "failure must not erase the prior resource snapshot")
		XCTAssertEqual(state.guardRules.map(\.ruleID), ["r"])
		XCTAssertEqual(state.notifyDefaultMinSeverity, 2)
		XCTAssertEqual(state.notifyOverrides, ["r": false])
		XCTAssertTrue(state.connected, "partial failure is not disconnection")
		XCTAssertTrue(state.needsAttention)
		XCTAssertTrue(state.lastError?.contains("Incidents") == true)
		XCTAssertTrue(state.lastError?.contains("Guard rules") == true)
		stub.incidentsError = nil; stub.resourcesError = nil; stub.rulesError = nil; stub.notifyRulesError = nil
		await state.performFetch()
		XCTAssertNil(state.lastError, "successful refresh must clear the stale-data warning")
	}

	func testFailedPostureRefreshCannotShowProtected() async {
		let stub = StubDaemonClient()
		let state = AppState(client: stub)
		await state.performFetch()
		stub.postureError = DaemonClientError.transport("fixture unavailable")
		await state.performFetch()
		XCTAssertEqual(state.posture?.state, "all-clear", "retain last-known posture, marked stale")
		XCTAssertTrue(state.needsAttention, "stale all-clear must not keep the icon reassuring")
		let view = ConsoleView(state: state, scrollable: false)
		XCTAssertTrue(view.showsHero)
		XCTAssertNotEqual(view.heroModel.title, "Protected")
		XCTAssertTrue(state.lastError?.contains("Posture") == true)
		stub.postureError = nil
		await state.performFetch()
		XCTAssertFalse(state.needsAttention)
		XCTAssertNil(state.lastError)
	}

    private func makeState(_ stub: StubDaemonClient) -> (AppState, NSMutableArray) {
        let state = AppState(client: stub)
        let notifications = NSMutableArray()
        state.notify = { notifications.add($0.id) }
        return (state, notifications)
    }

    private func flag(_ id: String, _ severity: Int = 3) -> FlagModel {
        FlagModel(id: id, rule: "proxy-secret-leak", severity: severity, ts: "", pid: 1,
                  agent: "claude", evidence: [EvidenceItemModel(kind: "violation", label: "e")])
    }

    func testAgentRootsFiltersToTreeRoots() async {
        let stub = StubDaemonClient()
        stub.status = StatusResponse(
            running: true, uptime: "1m", activeAgents: 1,
            agents: [
                AgentSummaryModel(pid: 500, name: "grok-build", rootPid: 500),
                AgentSummaryModel(pid: 501, name: "grok-build", rootPid: 500),
                AgentSummaryModel(pid: 502, name: "grok-build", rootPid: 500),
            ],
            proxyEnabled: false, proxyPort: 0, uninspectedEgress: 0,
            firewallStats: nil, trackedProcesses: 3)
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertEqual(state.agentRoots.map(\.pid), [500])
        XCTAssertEqual(state.activeAgentCount, 1)      // status field, not array length
        XCTAssertEqual(state.trackedProcessCount, 3)
    }

    func testFetchSurfacesMachineHeadroom() async {
        let stub = StubDaemonClient()
        stub.resources = ResourceSnapshotModel(host: HostPressureModel(
            totalMemoryBytes: 16 * 1024 * 1024 * 1024,
            availableMemoryBytes: 4 * 1024 * 1024 * 1024,
            agentMemoryBytes: 3 * 1024 * 1024 * 1024,
            nonAgentMemoryBytes: 9 * 1024 * 1024 * 1024,
            memoryPressure: "normal", thermalState: "nominal",
            headroomScore: 25, capacity: "constrained"))
        let (state, _) = makeState(stub)

        await state.performFetch()

        XCTAssertEqual(state.resources?.host?.availableMemoryBytes, 4 * 1024 * 1024 * 1024)
        XCTAssertEqual(state.resources?.host?.capacity, "constrained")
    }

    func testResourceInterventionTransitionNotifiesAfterBaseline() async {
        let stub = StubDaemonClient()
        stub.resources = ResourceSnapshotModel(host: nil, sessions: [
            ResourceSessionModel(key: "s1", name: "codex", control: ResourceSessionControlModel(state: "grace"))
        ])
        let state = AppState(client: stub)
        var notices: [ResourceInterventionNotice] = []
        state.notifyResource = { notices.append($0) }

        await state.performFetch()
        XCTAssertTrue(notices.isEmpty)

        stub.resources = ResourceSnapshotModel(host: nil, sessions: [
            ResourceSessionModel(key: "s1", name: "codex", control: ResourceSessionControlModel(
                state: "approval-required", pendingID: "resource-1", nextAction: "pause"))
        ])
        await state.performFetch()

        XCTAssertEqual(notices.count, 1)
        XCTAssertEqual(notices[0].sessionKey, "s1")
        XCTAssertEqual(notices[0].state, "approval-required")
        XCTAssertEqual(notices[0].action, "pause")
    }

	func testInitialResourceApprovalNotifiesImmediately() async {
		let stub = StubDaemonClient()
		stub.resources = ResourceSnapshotModel(host: nil, sessions: [
			ResourceSessionModel(key: "s1", name: "codex", control: ResourceSessionControlModel(
				state: "approval-required", pendingID: "resource-1", nextAction: "pause"))
		])
		let state = AppState(client: stub)
		var notices: [ResourceInterventionNotice] = []
		state.notifyResource = { notices.append($0) }

		await state.performFetch()

		XCTAssertEqual(notices.count, 1)
		XCTAssertEqual(notices[0].action, "pause")
	}

    func testAgentRootsFallbackWithoutRootPid() async {
        // Older daemon (no root_pid): every row is its own root.
        let stub = StubDaemonClient()
        stub.status = StatusResponse(
            running: true, uptime: "1m", activeAgents: 2,
            agents: [AgentSummaryModel(pid: 1, name: "claude"), AgentSummaryModel(pid: 2, name: "grok-build")],
            proxyEnabled: false, proxyPort: 0, uninspectedEgress: 0, firewallStats: nil)
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertEqual(state.agentRoots.count, 2)
        XCTAssertEqual(state.trackedProcessCount, 2) // falls back to array length
    }

    func testFirstFetchSeedsBaselineWithoutNotifying() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("old-1"), flag("old-2")]
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        // Days-old flags on launch must NOT storm the user with banners.
        XCTAssertEqual(notifications.count, 0)
        XCTAssertTrue(state.connected)
        XCTAssertEqual(state.flags.count, 2)
    }

    func testNewFlagsAfterBaselineNotifyOnce() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("old-1")]
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        XCTAssertEqual(notifications.count, 0)

        stub.flags = [flag("old-1"), flag("new-1")]
        await state.performFetch()
        XCTAssertEqual(notifications.count, 1)
        XCTAssertEqual(notifications[0] as? String, "new-1")

        // Same flag id again → no duplicate notification.
        await state.performFetch()
        XCTAssertEqual(notifications.count, 1)
    }

    func testLowSeverityFlagsNeverNotify() async {
        let stub = StubDaemonClient()
        stub.flags = []
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        stub.flags = [flag("low", 1)]
        await state.performFetch()
        XCTAssertEqual(notifications.count, 0)
    }

    func testWarningSeveritySilentUnderDefaultPolicy() async {
        // Default bar is severity 3: a sev-2 warning queues in the UI but
        // does not page — the keychain-storm fix.
        let stub = StubDaemonClient()
        stub.flags = []
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        stub.flags = [flag("warn-1", 2)]
        await state.performFetch()
        XCTAssertEqual(notifications.count, 0)
    }

    func testOverrideAlwaysNotifiesBelowBar() async {
        let stub = StubDaemonClient()
        stub.notifyRules = NotifyRulesResponse(defaultMinSeverity: 3, overrides: ["keychain-access": true])
        stub.flags = []
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        stub.flags = [FlagModel(id: "kc-1", rule: "keychain-access", severity: 1, ts: "", pid: 1,
                                agent: "codex", evidence: [EvidenceItemModel(kind: "violation", label: "e")])]
        await state.performFetch()
        XCTAssertEqual(notifications.count, 1)
    }

    func testOverrideNeverSuppressesCritical() async {
        let stub = StubDaemonClient()
        stub.notifyRules = NotifyRulesResponse(defaultMinSeverity: 3, overrides: ["proxy-secret-leak": false])
        stub.flags = []
        let (state, notifications) = makeState(stub)
        await state.performFetch()
        stub.flags = [flag("crit-1", 3)]
        await state.performFetch()
        XCTAssertEqual(notifications.count, 0)
    }

    func testSetNotifyOverrideAppliesLocallyAndPersists() async {
        let stub = StubDaemonClient()
        let (state, _) = makeState(stub)
        await state.performFetch()

        await state.setNotifyOverride(rule: "keychain-access", notify: false)
        XCTAssertEqual(state.notifyOverrides["keychain-access"], false)
        XCTAssertEqual(stub.setNotifyRuleCalls.count, 1)
        XCTAssertEqual(stub.setNotifyRuleCalls[0].rule, "keychain-access")
        XCTAssertEqual(stub.setNotifyRuleCalls[0].notify, false)

        // shouldNotify honors the local override immediately.
        XCTAssertFalse(state.shouldNotify(for: FlagModel(id: "x", rule: "keychain-access", severity: 3,
                                                         ts: "", pid: 1, agent: "codex", evidence: [])))

        // Clearing returns to the default bar.
        await state.setNotifyOverride(rule: "keychain-access", notify: nil)
        XCTAssertNil(state.notifyOverrides["keychain-access"])
        XCTAssertEqual(stub.setNotifyRuleCalls.count, 2)
        XCTAssertNil(stub.setNotifyRuleCalls[1].notify ?? nil)
    }

// Per-workspace notification scopes are the strongest tier: a scope beats the
// per-rule override and the default, matched by path prefix, longest first.
func testWorkspaceScopeBeatsRuleOverrideAndDefault() async {
    let stub = StubDaemonClient()
    stub.notifyRules = NotifyRulesResponse(
        defaultMinSeverity: 3,
        overrides: ["proxy-secret-leak": false],       // rule says never
        scopes: [NotifyScopeModel(workspace: "/Users/dev/work/prod", rule: "proxy-secret-leak", notify: true)])
    stub.flags = []
    let (state, _) = makeState(stub)
    await state.performFetch()

    // In the scoped workspace: the scope wins -> pages despite the rule "never".
    let scoped = FlagModel(id: "f1", rule: "proxy-secret-leak", severity: 3, ts: "", pid: 1,
                           agent: "claude", evidence: [], workspace: "/Users/dev/work/prod/api")
    XCTAssertTrue(state.shouldNotify(for: scoped))
    // Outside the scope: the per-rule override still applies (never).
    let outside = FlagModel(id: "f2", rule: "proxy-secret-leak", severity: 3, ts: "", pid: 1,
                            agent: "claude", evidence: [], workspace: "/Users/dev/other")
    XCTAssertFalse(state.shouldNotify(for: outside))
    // No workspace (older daemon): falls through to the rule override.
    let noWS = FlagModel(id: "f3", rule: "proxy-secret-leak", severity: 3, ts: "", pid: 1,
                         agent: "claude", evidence: [])
    XCTAssertFalse(state.shouldNotify(for: noWS))
}

    func testRetriageFeedbackLifecycle() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("rt-1", 3)]
        let (state, _) = makeState(stub)
        await state.performFetch()

        // Request marks the flag pending — the sheet shows progress.
        await state.retriageFlagWithFeedback(flag("rt-1", 3))
        XCTAssertNotNil(state.pendingRetriage["rt-1"])

        // Same verdict still → still pending (present ≠ landed).
        await state.performFetch()
        XCTAssertNotNil(state.pendingRetriage["rt-1"])

        // Fresh verdict → pending clears with a "verdict updated" notice.
        stub.flags = [FlagModel(id: "rt-1", rule: "proxy-secret-leak", severity: 3, ts: "", pid: 1,
                                agent: "claude", evidence: [EvidenceItemModel(kind: "violation", label: "e")],
                                advisor: AdvisorVerdictModel(assessment: "benign", confidence: 0.9,
                                                             rationale: "routine vendor traffic", suggestedAction: "none"))]
        await state.performFetch()
        XCTAssertNil(state.pendingRetriage["rt-1"])
        XCTAssertEqual(state.advisorNotice, "Advisor verdict updated for proxy-secret-leak")
    }

    func testRetriageTimeoutProducesHonestNotice() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("rt-2", 3)]
        let (state, _) = makeState(stub)
        await state.performFetch()
        await state.retriageFlagWithFeedback(flag("rt-2", 3))
        state.agePendingRetriageForTesting(id: "rt-2")

        await state.performFetch()
        XCTAssertNil(state.pendingRetriage["rt-2"])
        XCTAssertTrue(state.advisorNotice?.contains("new verdict") == true,
                      "timeout must explain itself, got: \(state.advisorNotice ?? "nil")")
    }

    func testRetriageWaitsForItsActiveTaskBeyondTheTimeout() async throws {
        let stub = StubDaemonClient()
        stub.flags = [flag("rt-active", 3)]
        stub.status = try JSONDecoder().decode(StatusResponse.self, from: Data(#"{"running":true,"uptime":"1m","active_agents":1,"advisor_health":{"enabled":true,"state":"inspecting","active_kind":"flag","active_subject":"rt-active","elapsed_ms":100000,"timeout_ms":120000}}"#.utf8))
        let (state, _) = makeState(stub)
        await state.performFetch()
        await state.retriageFlagWithFeedback(stub.flags[0])
        state.agePendingRetriageForTesting(id: "rt-active")
        await state.performFetch()
        XCTAssertNotNil(state.pendingRetriage["rt-active"])
        XCTAssertNil(state.advisorNotice)
    }

    func testRetriageRecognizesFreshIdenticalVerdict() async throws {
        let stub = StubDaemonClient()
        func reviewed(_ timestamp: String) throws -> FlagModel {
            let json = "{\"assessment\":\"benign\",\"rationale\":\"routine\",\"created_at\":\"\(timestamp)\"}"
            let verdict = try JSONDecoder().decode(AdvisorVerdictModel.self, from: Data(json.utf8))
            return FlagModel(id:"rt-same",rule:"proxy-secret-leak",severity:3,ts:"",pid:1,agent:"claude",evidence:[],advisor:verdict)
        }
        stub.flags = [try reviewed("2026-10-09T20:00:00Z")]
        let (state, _) = makeState(stub)
        await state.performFetch()
        await state.retriageFlagWithFeedback(stub.flags[0])
        stub.flags = [try reviewed("2026-10-09T20:02:00Z")]
        await state.performFetch()
        XCTAssertNil(state.pendingRetriage["rt-same"])
        XCTAssertEqual(state.advisorNotice, "Advisor verdict updated for proxy-secret-leak")
    }

    func testDismissFlagLeavesUnactedList() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("d-1", 3), flag("d-2", 3)]
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertEqual(state.unactedFlags.count, 2)

        await state.dismissFlag(flag("d-1", 3))
        // Local echo: the dismissed flag stops needing action immediately.
        XCTAssertEqual(state.unactedFlags.map(\.id), ["d-2"])
    }

    func testOnlyCriticalFlagsDemandAction() async {
        // Informational and warning flags stay in the console's history —
        // they must not occupy the popover's needs-a-decision list.
        let stub = StubDaemonClient()
        stub.flags = [flag("kc-info", 1), flag("warn", 2), flag("crit", 3)]
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertEqual(state.unactedFlags.map(\.id), ["crit"])
    }

    func testTransportErrorClearsAllDaemonState() async {
        let stub = StubDaemonClient()
        stub.flags = [flag("f1")]
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertTrue(state.connected)
        XCTAssertFalse(state.flags.isEmpty)
        // Critical posture and a pending guard: both must survive one
        // tolerated failure and be dropped, like everything else, on the
        // second — otherwise needsAttention can keep the critical icon lit,
        // and the popover can keep exposing a guard mutation button, while
        // disconnected.
        state.seedPostureForTesting(
            PostureModel(state: "critical", needsYou: 1, summary: "1 item needs you", connected: true),
            pendingGuard: GuardPending(id: "g1", agent: "claude", tool: "Read", path: "/p/.env",
                                       ruleID: "env-files", ts: "", scopeText: nil, advisor: nil))
        XCTAssertTrue(state.needsAttention)

        stub.statusError = DaemonClientError.transport("daemon gone")
        await state.performFetch()
        // ONE transport failure is ambiguous (a slow /status join measured
        // 2–4s with ~400 live pids, past the socket timeout) — the UI must
        // not flap to Disconnected on it. It surfaces the error but keeps
        // the last-known state and the connected posture.
        XCTAssertTrue(state.connected, "a single timeout must not flip to Disconnected")
        XCTAssertNotNil(state.lastError)
        XCTAssertNotNil(state.posture, "one tolerated failure must not drop posture")
        XCTAssertNotNil(state.pendingGuard, "one tolerated failure must not drop the pending guard")

        // Second consecutive transport failure: really gone. Drop everything.
        await state.performFetch()
        XCTAssertFalse(state.connected)
        XCTAssertTrue(state.flags.isEmpty)
        XCTAssertTrue(state.guardRules.isEmpty)
        XCTAssertNil(state.status)
        XCTAssertNil(state.posture)
        XCTAssertNil(state.pendingGuard)
        XCTAssertFalse(state.needsAttention)
        XCTAssertNotNil(state.lastError)
    }

    func testSuccessResetsTransportFailureStreak() async {
        let stub = StubDaemonClient()
        let (state, _) = makeState(stub)
        await state.performFetch() // baseline: connected

        stub.statusError = DaemonClientError.transport("blip")
        await state.performFetch() // failure #1 — tolerated
        XCTAssertTrue(state.connected)

        stub.statusError = nil
        await state.performFetch() // recovers
        XCTAssertTrue(state.connected)

        stub.statusError = DaemonClientError.transport("blip again, much later")
        await state.performFetch() // a NEW single failure — also tolerated
        XCTAssertTrue(state.connected)
        XCTAssertNotNil(state.lastError) // …but honestly surfaced
    }

    func testDecodeErrorKeepsConnected() async {
        let stub = StubDaemonClient()
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertTrue(state.connected)

        stub.statusError = DaemonClientError.decode("garbage payload")
        await state.performFetch()
        // A daemon answering garbage is UP and misbehaving — not "Disconnected".
        XCTAssertTrue(state.connected)
        XCTAssertTrue(state.lastError?.contains("decode error") ?? false)
    }

    func testGuardDecodeFailureIsSurfacedNotSwallowed() async {
        let stub = StubDaemonClient()
        stub.guardError = DaemonClientError.decode("bad guard payload")
        let (state, _) = makeState(stub)
        await state.performFetch()
        XCTAssertTrue(state.connected) // the rest of the daemon is fine
        XCTAssertTrue(state.lastError?.contains("guard check failed") ?? false)
    }

    func testResumeReseedsNotificationBaseline() async {
        let stub = StubDaemonClient()
        let (state, notifications) = makeState(stub)
        await state.performFetch() // baseline seed
        XCTAssertEqual(notifications.count, 0)

        // Flags arrive, then the user pauses: more flags accrue unseen.
        stub.flags = [flag("during-pause-1"), flag("during-pause-2")]
        state.isPaused = true
        state.togglePause() // resume
        XCTAssertFalse(state.isPaused)
        await state.performFetch()
        // The whole pause-window batch is baseline, not news — no banner storm.
        XCTAssertEqual(notifications.count, 0)
        XCTAssertEqual(state.flags.count, 2)
    }

    func testGuardPromptStillFlowsWhilePaused() async {
        let stub = StubDaemonClient()
        stub.pending = [GuardPending(id: "g1", agent: "claude", tool: "Read",
                                     path: "/Users/x/.ssh/id_ed25519", ruleID: "ssh-keys",
                                     ts: "", scopeText: nil, advisor: nil)]
        let (state, _) = makeState(stub)
        state.testHookSkipPromptDialog = true // NSAlert.runModal is untestable
        state.isPaused = true
        state.fetch()
        // Give the detached poll task a beat; the prompt path must be live
        // even with alerts silenced — agents block on this decision.
        for _ in 0..<50 {
            if state.promptingIDForTesting == "g1" { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(state.promptingIDForTesting, "g1")
    }

    /// A request answered in the console (or expired) leaves the pending list;
    /// the native alert for it is withdrawn, not left up with stale content.
    func testNativeGuardAlertWithdrawsWhenAnsweredElsewhere() async {
        let stub = StubDaemonClient()
        stub.pending = [GuardPending(id: "g1", agent: "claude", tool: "Read",
                                     path: "/Users/x/.ssh/id_ed25519", ruleID: "ssh-keys",
                                     ts: "", scopeText: nil, advisor: nil)]
        let (state, _) = makeState(stub)
        state.testHookSkipPromptDialog = true
        var withdrawn = 0
        state.withdrawGuardAlert = { withdrawn += 1 }
        await state.performFetch()
        XCTAssertEqual(state.promptingIDForTesting, "g1")
        stub.pending = []
        await state.performFetch()
        XCTAssertEqual(withdrawn, 1)
        XCTAssertNil(state.promptingIDForTesting)
    }

    /// The alert runs after the fetch that found the request has returned, so
    /// the next poll is not frozen behind it; a withdrawn alert answers nothing.
    func testGuardAlertDoesNotHoldTheFetchLoop() async {
        let stub = StubDaemonClient()
        stub.pending = [GuardPending(id: "g1", agent: "claude", tool: "Read",
                                     path: "/Users/x/.ssh/id_ed25519", ruleID: "ssh-keys",
                                     ts: "", scopeText: nil, advisor: nil)]
        let (state, _) = makeState(stub)
        var fetchingWhileShown: Bool?
        state.runGuardPrompt = { _ in
            fetchingWhileShown = state.isFetchingForTesting
            return .withdrawn
        }
        state.fetch()
        for _ in 0..<100 where fetchingWhileShown == nil {
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertEqual(fetchingWhileShown, false)
        try? await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(stub.guardResolveCalls.count, 0, "a withdrawn alert must not submit an answer")
    }

    func testGuardResolvedTimeoutAndQueueFullNotifyViaNotificationManager() async {
        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let manager = NotificationManager()
        var delivered: [NotificationManager.GuardResolutionBanner] = []
        manager.guardResolutionDelivery = { delivered.append($0) }
        state.notifyGuardResolution = { manager.sendGuardResolutionNotification($0) }

        // Structured JSON with reason == "timeout"
        state.handleStreamEvent(SSEFrame(
            event: "guard-resolved",
            data: #"{"id":"g-timeout-1","reason":"timeout","agent":"claude","tool":"Read","path":"/Users/dev/workspace/.env","pid":412,"ts":"2026-12-23T20:00:00Z"}"#
        ))
        // Duplicate delivery of the same ID must be deduplicated
        state.handleStreamEvent(SSEFrame(
            event: "guard-resolved",
            data: #"{"id":"g-timeout-1","reason":"timeout","agent":"claude","tool":"Read","path":"/Users/dev/workspace/.env","pid":412,"ts":"2026-12-23T20:00:01Z"}"#
        ))

        // Structured JSON with reason == "queue-full"
        state.handleStreamEvent(SSEFrame(
            event: "guard-resolved",
            data: #"{"id":"g-qfull-1","reason":"queue-full","agent":"codex","tool":"Bash","path":"/tmp/deploy.sh"}"#
        ))

        // Daemon Event.Detail encoding ("reason:agent:tool:path")
        state.handleStreamEvent(SSEFrame(
            event: "guard-resolved",
            data: #"{"detail":"timeout:grok-build:Write:/Users/dev/project/secret.txt","ts":"2026-12-23T20:01:00Z"}"#
        ))
        state.handleStreamEvent(SSEFrame(
            event: "guard-resolved",
            data: #"{"detail":"queue-full:openclaw:Bash:/tmp/run.sh","ts":"2026-12-23T20:01:05Z"}"#
        ))

        // Ordinary explicit resolves must NOT trigger timeout/queue-full notifications
        for frameData in [
            #"{"detail":"allow/once"}"#,
            #"{"detail":"deny/once"}"#,
            #"{"detail":"path-allow"}"#,
            #"{"reason":"allow","agent":"claude","tool":"Read"}"#,
            #"{}"#,
        ] {
            state.handleStreamEvent(SSEFrame(event: "guard-resolved", data: frameData))
        }

        XCTAssertEqual(delivered.count, 4)
        XCTAssertEqual(delivered[0].title, "Approval timed out")
        XCTAssertEqual(delivered[0].subtitle, "Claude Code · PID 412")
        XCTAssertEqual(delivered[0].body, "Blocked Read for Claude Code — no response before deadline.")

        XCTAssertEqual(delivered[1].title, "Approval queue full")
        XCTAssertNil(delivered[1].subtitle)
        XCTAssertEqual(delivered[1].body, "Blocked Bash for Codex — clear pending prompts in Secure Agent.")

        XCTAssertEqual(delivered[2].title, "Approval timed out")
        XCTAssertEqual(delivered[2].body, "Blocked Write for Grok Build — no response before deadline.")

        XCTAssertEqual(delivered[3].title, "Approval queue full")
        XCTAssertEqual(delivered[3].body, "Blocked Bash for OpenClaw — clear pending prompts in Secure Agent.")
    }

    // MARK: - Agent tree grouping

    private func agent(_ pid: Int32, root: Int32? = nil, ppid: Int32? = nil,
                       started: String? = nil, seen: String? = nil, rss: UInt64? = nil,
                       cpu: Double? = nil) -> AgentSummaryModel {
        AgentSummaryModel(pid: pid, name: "claude", rootPid: root ?? pid,
                          ppid: ppid, startedAt: started, lastSeenAt: seen, rssBytes: rss,
                          cpuPercent: cpu)
    }

    func testAgentRowsGroupTreesAndSortByLastActivity() {
        let stub = StubDaemonClient()
        // Session A: root 100 + children 101, 102. Session B: root 200 alone.
        stub.status.agents = [
            agent(100, root: 100, ppid: 1, started: "2026-09-11T10:00:00Z", seen: "2026-09-11T12:00:00Z", rss: 100),
            agent(101, root: 100, ppid: 100, started: "2026-09-11T10:01:00Z", seen: "2026-09-11T11:30:00Z", rss: 50),
            agent(102, root: 100, ppid: 100, started: "2026-09-11T10:02:00Z", seen: "2026-09-11T12:00:00Z", rss: 70),
            agent(200, root: 200, ppid: 1, started: "2026-09-11T09:00:00Z", seen: "2026-09-11T11:00:00Z", rss: 30),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)

        let rows = state.agentRows(sortedBy: .lastActivity)
        // Roots first within ordering; most-recent family first (tree 100 @
        // 12:00 beats tree 200 @ 11:00).
        XCTAssertEqual(rows.map(\.agent.pid), [100, 101, 102, 200])
        XCTAssertEqual(rows.map(\.depth), [0, 1, 1, 0])
        // Root 100 aggregates family memory: 100 + 50 + 70.
        XCTAssertEqual(rows[0].familyRSSBytes, 220)
        XCTAssertEqual(rows[0].childCount, 2)
        // Children carry their own RSS, no family aggregate.
        XCTAssertNil(rows[1].familyRSSBytes)
        XCTAssertEqual(rows[1].agent.rssBytes, 50)
    }

    func testAgentRowsSortByCreatedIsChronological() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(200, root: 200, ppid: 1, started: "2026-09-11T09:00:00Z"),
            agent(100, root: 100, ppid: 1, started: "2026-09-11T10:00:00Z"),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        // Oldest session first: reading top-down = spawn order story.
        XCTAssertEqual(state.agentRows(sortedBy: .created).map(\.agent.pid), [200, 100])
    }

    func testAgentRowsSortByMemoryFamiliesAggregate() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(200, root: 200, ppid: 1, rss: 900),
            agent(100, root: 100, ppid: 1, rss: 100),
            agent(101, root: 100, ppid: 100, rss: 950),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        // Tree 100 totals 1050 > tree 200's 900 → 100 first.
        let rows = state.agentRows(sortedBy: .memory)
        XCTAssertEqual(rows.first?.agent.pid, 100)
        XCTAssertEqual(rows.first?.familyRSSBytes, 1050)
    }

    func testAgentRowsSortByImpactAndAggregateFamilyCPU() {
        let gib = UInt64(1024 * 1024 * 1024)
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(100, root: 100, ppid: 1, rss: gib, cpu: 80),
            agent(101, root: 100, ppid: 100, rss: 64, cpu: 70),
            agent(200, root: 200, ppid: 1, rss: 3 * gib, cpu: 0),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)

        let rows = state.agentRows(sortedBy: .impact)
        XCTAssertEqual(rows.first?.agent.pid, 100)
        XCTAssertEqual(rows.first?.familyCPUPercent, 150)
    }

    func testAgentRowsKeepUnavailableFamilyCPUUnknown() {
        let stub = StubDaemonClient()
        stub.status.agents = [agent(100, root: 100, ppid: 1, rss: 100)]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)

        XCTAssertNil(state.agentRows(sortedBy: .impact).first?.familyCPUPercent)
    }

    func testAgentRowsTreatsOrphanChildAsStillInTree() {
        // A child whose parent pid left the table but root_pid still points
        // at the family stays grouped — that's exactly the subagent case.
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(100, root: 100, ppid: 1),
            agent(102, root: 100, ppid: 999), // spawned by a now-dead middle proc
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let rows = state.agentRows(sortedBy: .created)
        XCTAssertEqual(rows.count, 2)
        XCTAssertEqual(rows[0].agent.pid, 100)
        XCTAssertEqual(rows[1].agent.pid, 102)
        XCTAssertEqual(rows[1].depth, 1)
    }
}

@MainActor
final class WeeklyDigestTests: XCTestCase {
    func testShouldSendOnlyMondayAtNineOncePerWeek() {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "UTC")!
        // Monday 2026-09-07 is a Monday (verified: 2026-09-07 was a Monday).
        let mon9 = cal.date(from: DateComponents(year: 2026, month: 9, day: 7, hour: 9, minute: 30))!
        let mon8 = cal.date(from: DateComponents(year: 2026, month: 9, day: 7, hour: 8, minute: 59))!
        let tue9 = cal.date(from: DateComponents(year: 2026, month: 9, day: 8, hour: 9, minute: 0))!

        XCTAssertTrue(AppState.shouldSendWeeklyDigest(now: mon9, lastSentWeek: nil, calendar: cal))
        XCTAssertFalse(AppState.shouldSendWeeklyDigest(now: mon8, lastSentWeek: nil, calendar: cal))
        XCTAssertFalse(AppState.shouldSendWeeklyDigest(now: tue9, lastSentWeek: nil, calendar: cal))
        // Already sent this ISO week.
        let key = AppState.currentWeekKey(now: mon9, calendar: cal)
        XCTAssertFalse(AppState.shouldSendWeeklyDigest(now: mon9, lastSentWeek: key, calendar: cal))
    }

    func testDigestTextPluralization() {
        XCTAssertEqual(AppState.weeklyDigestText(flags7d: 3, blockedLeaks: 1, approvals: 2, openIncidents: 0),
                       "3 flags · 1 blocked leak · 2 allowlist approvals · 0 open incidents")
        XCTAssertEqual(AppState.weeklyDigestText(flags7d: 1, blockedLeaks: 2, approvals: 1, openIncidents: 1),
                       "1 flag · 2 blocked leaks · 1 allowlist approval · 1 open incident")
    }

    // The digest goes through the shared notification manager, which needs an
    // app bundle; the test runner is not one.
    func testWeeklyDigestOutsideAnAppBundleDoesNotThrow() async {
        let state = AppState(client: StubDaemonClient())
        let key = "weeklyDigestLastWeek"
        let saved = AppPreferences.shared.string(forKey: key)
        defer { AppPreferences.shared.set(saved, forKey: key) }
        AppPreferences.shared.removeObject(forKey: key)
        let monday = Calendar.current.date(from: DateComponents(year: 2026, month: 10, day: 19, hour: 9, minute: 15))!
        await state.maybeSendWeeklyDigest(now: monday)
        XCTAssertEqual(AppPreferences.shared.string(forKey: key), AppState.currentWeekKey(now: monday))
    }
}


// MARK: - Harness grouping (provider → sessions → subagents)

@MainActor
final class HarnessGroupTests: XCTestCase {
    private func agent(_ pid: Int32, name: String, root: Int32, ppid: Int32,
                       started: String = "", seen: String = "", rss: UInt64? = nil) -> AgentSummaryModel {
        AgentSummaryModel(pid: pid, name: name, rootPid: root, ppid: ppid,
                          startedAt: started, lastSeenAt: seen, rssBytes: rss)
    }

    func testHarnessGroupsSplitByProvider() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(100, name: "claude", root: 100, ppid: 1, seen: "2026-09-11T12:00:00Z"),
            agent(101, name: "claude", root: 100, ppid: 100),
            agent(200, name: "grok-build", root: 200, ppid: 1, seen: "2026-09-11T11:00:00Z"),
            agent(300, name: "codex", root: 300, ppid: 1),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let groups = state.harnessGroups(sortedBy: .lastActivity)
        // 3 harness groups from 4 processes.
        XCTAssertEqual(groups.map(\.name), ["claude", "grok-build", "codex"])
        let claude = groups[0]
        XCTAssertEqual(claude.sessionCount, 1)
        XCTAssertEqual(claude.processCount, 2)
        // Group aggregates family memory.
        if let rss = claude.totalRSSBytes { XCTAssertEqual(Int(rss), 0) }
        XCTAssertEqual(groups[0].trees.count, 1)
        XCTAssertEqual(groups[0].trees[0].1.count, 1) // 1 subagent under the session
    }

    func testMultipleSessionsWithinOneHarness() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(100, name: "claude", root: 100, ppid: 1, seen: "2026-09-11T12:00:00Z"),
            agent(150, name: "claude", root: 150, ppid: 1, seen: "2026-09-11T11:00:00Z"),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let groups = state.harnessGroups(sortedBy: .lastActivity)
        XCTAssertEqual(groups.count, 1)
        XCTAssertEqual(groups[0].sessionCount, 2)
        // Most-recent session first within the group.
        XCTAssertEqual(groups[0].trees.first?.0.pid, 100)
    }
}

final class SessionBoardTests: XCTestCase {
    func testCwdLeafIsProjectFolder() {
        let a = AgentSummaryModel(pid: 1, name: "claude", cwd: "/Users/dev/workspace/api-service")
        XCTAssertEqual(a.cwdLeaf, "api-service")
    }

    func testCwdLeafFallsBackToHarnessName() {
        let a = AgentSummaryModel(pid: 1, name: "codex")
        XCTAssertEqual(a.cwdLeaf, "codex")
    }
}

@MainActor
final class SessionBoardRowTests: XCTestCase {
    private func agent(_ pid: Int32, name: String, root: Int32, ppid: Int32,
                       cwd: String? = nil, seen: String = "", rss: UInt64? = nil,
                       cpu: Double? = nil) -> AgentSummaryModel {
        AgentSummaryModel(pid: pid, name: name, cwd: cwd, rootPid: root, ppid: ppid,
                          lastSeenAt: seen, rssBytes: rss, cpuPercent: cpu)
    }

    func testSessionBoardRowsAreRootsOnlySortedByActivity() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(5822, name: "claude", root: 5821, ppid: 5821, rss: 50),
            agent(5821, name: "claude", root: 5821, ppid: 1,
                  cwd: "/Users/dev/workspace/api-service",
                  seen: "2026-09-11T12:00:00Z", rss: 100),
            agent(6033, name: "grok-build", root: 6033, ppid: 1,
                  cwd: "/Users/dev/projects/web-app",
                  seen: "2026-09-11T11:00:00Z", rss: 10),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let rows = state.sessionBoardRows(sortedBy: .lastActivity)
        XCTAssertEqual(rows.map(\.agent.pid), [5821, 6033])
        XCTAssertEqual(rows[0].agent.cwdLeaf, "api-service")
        XCTAssertEqual(rows[0].familyRSSBytes, 150)
        XCTAssertEqual(rows[0].childCount, 1)
        XCTAssertEqual(rows[1].agent.cwdLeaf, "web-app")
    }

    func testSessionBoardRowsDoesNotCapAtSix() {
        let stub = StubDaemonClient()
        stub.status.agents = (1...8).map { i in
            agent(Int32(i), name: "claude", root: Int32(i), ppid: 1,
                  cwd: "/tmp/p\(i)", seen: "2026-09-11T12:00:0\(i)Z")
        }
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        XCTAssertEqual(state.sessionBoardRows(sortedBy: .lastActivity).count, 8)
    }

    func testSessionBoardRowsPrefersDaemonTrees() {
        let stub = StubDaemonClient()
        stub.status.agents = [
            agent(99, name: "should-ignore", root: 99, ppid: 1, cwd: "/tmp/wrong"),
        ]
        stub.status.trees = [
            AgentTreeModel(
                root: agent(10, name: "claude", root: 10, ppid: 1, cwd: "/tmp/proj", seen: "2026-09-15T12:00:00Z", rss: 100),
                children: [agent(11, name: "claude", root: 10, ppid: 10, rss: 50)],
                rssBytes: 150,
                lastSeenAt: "2026-09-15T12:00:00Z",
                cpuPercent: 42),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        let rows = state.sessionBoardRows(sortedBy: .lastActivity)
        XCTAssertEqual(rows.map(\.agent.pid), [10])
        XCTAssertEqual(rows[0].agent.cwdLeaf, "proj")
        XCTAssertEqual(rows[0].familyRSSBytes, 150)
        XCTAssertEqual(rows[0].familyCPUPercent, 42)
        XCTAssertEqual(rows[0].childCount, 1)
    }

    func testMonitorVendorKeyIDsSkipsBlockAndNonVendor() {
        let stub = StubDaemonClient()
        stub.status.firewallStats = [
            "openai-key": RuleStatModel(mode: "monitor", type: "vendor-key"),
            "anthropic-key": RuleStatModel(mode: "block", type: "vendor-key"),
            "aws-key": RuleStatModel(mode: "monitor", type: "cloud-key"),
        ]
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        XCTAssertEqual(state.monitorVendorKeyIDs, ["openai-key"])
        XCTAssertFalse(state.showFleetPanel)
    }

    /// Settings' Block all / Monitor all: every listed rule is sent, and a
    /// refused rule is named instead of the switch silently staying put.
    func testBulkFirewallModeSendsEveryRuleAndNamesRefusals() async {
        let stub = StubDaemonClient()
        stub.refusedFirewallRules = ["aws-key"]
        let state = AppState(client: stub)
        await state.setFirewallMode(rules: ["openai-key", "aws-key", "jwt"], mode: "block")
        XCTAssertEqual(stub.setFirewallModeCalls.map(\.rule), ["openai-key", "aws-key", "jwt"])
        XCTAssertTrue(stub.setFirewallModeCalls.allSatisfy { $0.mode == "block" })
        XCTAssertEqual(state.lastError, "could not set aws-key to block")
    }

    func testBulkFirewallModeLeavesNoErrorWhenAllApply() async {
        let stub = StubDaemonClient()
        let state = AppState(client: stub)
        await state.setFirewallMode(rules: ["openai-key"], mode: "monitor")
        XCTAssertEqual(stub.setFirewallModeCalls.map(\.mode), ["monitor"])
        XCTAssertNil(state.lastError)
    }

    func testShowFleetPanelWhenConfigured() {
        let stub = StubDaemonClient()
        stub.status.fleetConfigured = true
        let state = AppState(client: stub)
        state.seedForTesting(status: stub.status)
        XCTAssertTrue(state.showFleetPanel)
    }

    func testProcessResourceTransitionsHandlesDuplicateSessionKeysWithoutTrapping() async {
        let stub = StubDaemonClient()
        let control = ResourceSessionControlModel(
            state: "grace", pendingID: "p1", lastAction: nil, lastError: nil, nextAction: "pause"
        )
        let sessionA = ResourceSessionModel(
            key: "dup-session", name: "claude", kind: "agent", control: control
        )
        let sessionB = ResourceSessionModel(
            key: "dup-session", name: "claude", kind: "agent", control: control
        )
        stub.resources = ResourceSnapshotModel(host: nil, sessions: [sessionA, sessionB])
        let state = AppState(client: stub)
        await state.performFetch()
        XCTAssertTrue(state.connected)
        XCTAssertEqual(state.resources?.sessions?.count, 2)
    }

    func testActionErrorPersistsAcrossImmediatePerformFetchUntilCleared() async {
        let stub = StubDaemonClient()
        stub.refusedFirewallRules = ["aws-key"]
        let state = AppState(client: stub)
        await state.setFirewallMode(rules: ["aws-key"], mode: "block")
        XCTAssertEqual(state.lastError, "could not set aws-key to block")
        await state.performFetch()
        XCTAssertEqual(state.lastError, "could not set aws-key to block")
        state.refresh()
        await state.performFetch()
        XCTAssertNil(state.lastError)
    }

    func testLightRefreshFlagsReconcilesPendingRetriage() async {
        let stub = StubDaemonClient()
        let initialFlag = FlagModel(
            id: "f-rt", rule: "proxy-secret-leak", severity: 3, ts: "2026-09-20T00:00:00Z",
            pid: 42, agent: "claude", evidence: [EvidenceItemModel(kind: "violation", label: "e")],
            advisor: AdvisorVerdictModel(assessment: "suspicious", confidence: 0.7, rationale: "initial", suggestedAction: nil)
        )
        stub.flags = [initialFlag]
        let state = AppState(client: stub)
        await state.performFetch()
        await state.retriageFlagWithFeedback(initialFlag)
        XCTAssertNotNil(state.pendingRetriage["f-rt"])

        // Same signature fields for id/acknowledged/disposition/explain.assessment,
        // updated advisor rationale/assessment triggers reconciliation in lightRefresh.
        stub.flags = [
            FlagModel(
                id: "f-rt", rule: "proxy-secret-leak", severity: 3, ts: "2026-09-20T00:00:00Z",
                pid: 42, agent: "claude", evidence: [EvidenceItemModel(kind: "violation", label: "e")],
                advisor: AdvisorVerdictModel(assessment: "benign", confidence: 0.9, rationale: "rechecked", suggestedAction: nil)
            )
        ]
        await state.lightRefresh([.flags])
        XCTAssertNil(state.pendingRetriage["f-rt"])
        XCTAssertEqual(state.advisorNotice, "Advisor verdict updated for proxy-secret-leak")
    }

    func testEventTimeParseConcurrentCalls() async throws {
        let inputs = ["2026-09-15T01:02:03.456789Z", "2026-09-15T01:02:03Z"]
        try await withThrowingTaskGroup(of: [Date?].self) { group in
            for _ in 0..<8 {
                group.addTask {
                    var parsed: [Date?] = []
                    for i in 0..<50 {
                        parsed.append(EventTime.parse(inputs[i % inputs.count]))
                    }
                    return parsed
                }
            }
            for try await dates in group {
                XCTAssertTrue(dates.allSatisfy { $0 != nil })
            }
        }
    }

    func testPerformFetchRunsSectionRequestsConcurrently() async {
        let stub = StubDaemonClient()
        stub.sectionDelayNanoseconds = 30_000_000
        let state = AppState(client: stub)
        await state.performFetch()
        XCTAssertTrue(state.connected)
        XCTAssertGreaterThan(stub.maxConcurrentFetches, 1)
    }

}

// MARK: - SSE chunked-body decoding (the reconnect-loop fix)

@MainActor
final class SSEDechunkerTests: XCTestCase {
    func testDechunksAcrossReadBoundaries() {
        var d = ChunkedBodyDechunker()
        d.isChunked = true
        // Two chunks split at hostile boundaries.
        let body = "8\r\n: ping\n\n\r\n12\r\n: hello world!!!\n\n\r\n0\r\n\r\n"
        let bytes = Array(body.utf8)
        var out: [String] = []
        var i = 0
        while i < bytes.count {
            let take = min(7, bytes.count - i) // tiny reads, mid-frame splits
            for piece in d.append(Data(bytes[i..<i+take])) {
                out.append(String(decoding: piece, as: UTF8.self))
            }
            i += take
        }
        XCTAssertEqual(out.joined(), ": ping\n\n: hello world!!!\n\n")
    }

    func testPassthroughWhenNotChunked() {
        var d = ChunkedBodyDechunker()
        d.isChunked = false
        let out = d.append(Data(": raw\n\n".utf8))
        XCTAssertEqual(out.map { String(decoding: $0, as: UTF8.self) }.joined(), ": raw\n\n")
    }

    func testMalformedSizeSetsFramingErrorAndResets() {
        var d = ChunkedBodyDechunker()
        d.isChunked = true
        _ = d.append(Data("zzz\r\n".utf8)) // bad hex → framingError + reset
        XCTAssertTrue(d.framingError)
        let out = d.append(Data("5\r\nhello\r\n0\r\n\r\n".utf8))
        XCTAssertEqual(out.map { String(decoding: $0, as: UTF8.self) }.joined(), "hello")
    }
}


// MARK: - Advisor persistence (mode/endpoint/model must survive restarts)

final class AdvisorConfigReaderTests: XCTestCase {
    func testCanonicalExistingSettingRoundTripsWithoutManagedKey() throws {
        let saved = try AdvisorPreferences.settingModel(
            "proxy_enabled: true\n", managed: false,
            endpoint: "http://127.0.0.1:11434", model: "qwen3.8:27b-mlx")
        XCTAssertFalse(saved.contains("managed:"))
        let restored = AdvisorPreferences.persistedChoice(saved)
        XCTAssertEqual(restored.mode, "existing")
        XCTAssertEqual(restored.endpoint, "http://127.0.0.1:11434")
        XCTAssertEqual(restored.model, "qwen3.8:27b-mlx")
    }

    func testEnabledOnlyAdvisorBlockIsStillUnconfigured() {
        let restored = AdvisorPreferences.persistedChoice("advisor:\n  enabled: true\n")
        XCTAssertNil(restored.mode)
        XCTAssertNil(restored.endpoint)
        XCTAssertNil(restored.model)
    }

    func testReadsManagedModel() {
        let yaml = """
        advisor:
          enabled: true
          managed: true
          managed_model: "qwen3.8:27b-mlx"
        """
        let c = AdvisorPreferences.persistedChoice(yaml)
        XCTAssertEqual(c.mode, "managed")
        XCTAssertEqual(c.model, "qwen3.8:27b-mlx")
    }

    func testReadsExistingEndpoint() {
        let yaml = """
        other: 1
        advisor:
          enabled: true
          managed: false
          endpoint: "http://127.0.0.1:11434"
          model: "qwen3.8:27b-mlx"
        """
        let c = AdvisorPreferences.persistedChoice(yaml)
        XCTAssertEqual(c.mode, "existing")
        XCTAssertEqual(c.endpoint, "http://127.0.0.1:11434")
        XCTAssertEqual(c.model, "qwen3.8:27b-mlx")
    }

    func testMissingAdvisorBlockIsNilNotFalsePositive() {
        let c = AdvisorPreferences.persistedChoice("other: 1\n")
        XCTAssertNil(c.mode)
        XCTAssertNil(c.model)
    }
}


// MARK: - Provider toggles (disabled_agents)

final class DisabledAgentsTests: XCTestCase {
    func testReadsEmptyWhenAbsent() throws {
        XCTAssertNil(try ConfigDocument("advisor:\n  enabled: true\n").list("disabled_agents"))
    }

    func testReadsList() throws {
        let yaml = """
        disabled_agents:
          - grok-build
          - codex
        advisor:
          enabled: true
        """
        XCTAssertEqual(try ConfigDocument(yaml).list("disabled_agents"), ["grok-build", "codex"])
    }

    func testWriteAppendsAtTopPreservingRest() throws {
        let yaml = "# comment\nadvisor:\n  enabled: true\n"
        let out = try ConfigDocument(yaml).settingList("disabled_agents", to: ["ollama"]).text
        XCTAssertTrue(out.contains("disabled_agents:\n  - ollama"))
        XCTAssertTrue(out.contains("advisor:\n  enabled: true"))
    }

    func testWriteReplacesExistingBlock() throws {
        let yaml = "disabled_agents:\n  - grok-build\nadvisor:\n  enabled: true\n"
        let out = try ConfigDocument(yaml).settingList("disabled_agents", to: ["opencode"]).text
        XCTAssertTrue(out.contains("- opencode"))
        XCTAssertFalse(out.contains("- grok-build"))
        XCTAssertEqual(try ConfigDocument(out).list("disabled_agents"), ["opencode"])
    }

    func testEmptyWriteRemovesBlock() throws {
        let yaml = "disabled_agents:\n  - grok-build\nother: 1\n"
        let out = try ConfigDocument(yaml).removing("disabled_agents").text
        XCTAssertFalse(out.contains("disabled_agents"))
        XCTAssertTrue(out.contains("other: 1"))
    }
}


// MARK: - Flag grouping (identical repeats are ONE decision)
