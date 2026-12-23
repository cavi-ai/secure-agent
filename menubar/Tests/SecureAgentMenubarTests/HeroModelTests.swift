import SwiftUI
import XCTest
@testable import SecureAgentMenubar

/// The popover hero reads the daemon's verdict: state from /posture, the top
/// unacted flag by served disposition, and its recommended action.
@MainActor
final class HeroModelTests: XCTestCase {

    private func state(flags: [FlagModel]) -> AppState {
        AppState.previewFlags(flags)
    }

    private func flag(id: String, sev: Int, acked: Bool) -> FlagModel {
        FlagModel(id: id, rule: "keychain-access", severity: sev, ts: "",
                  pid: 901, agent: "grok-build", evidence: [], acknowledged: acked)
    }

    private func served(_ id: String, sev: Int = 3, disposition: String, text: String,
                        rec: String? = nil, acked: Bool = false) -> FlagModel {
        let actions = ["allow-host", "dismiss"].map {
            FlagExplainAction(id: $0, label: $0 == "allow-host" ? "Allow api.example.com for grok-build" : "Dismiss",
                              consequence: "c-\($0)", method: "POST", path: $0 == "allow-host" ? "/allowlist" : "/flags/acknowledge",
                              body: ["agent": .string("grok-build")], recommended: $0 == rec ? true : nil)
        }
        return FlagModel(id: id, rule: "sensitive-read-then-connect", severity: sev, ts: "", pid: 901, agent: "grok-build",
                         evidence: [], acknowledged: acked, title: "Agent read a secret, then connected out",
                         explain: FlagExplain(what: "Grok Build read a sensitive file, then reached api.example.com.",
                                              disposition: FlagDisposition(state: disposition, text: text, why: ""),
                                              actions: actions))
    }

    /// A served flag whose daemon assessment carries `risk`, with a legacy
    /// disposition that may disagree with it.
    private func assessed(_ id: String, risk: String, disposition: String = "critical", acked: Bool = false) throws -> FlagModel {
        let json = #"{"id":"\#(id)","rule":"sensitive-read-then-connect","severity":3,"ts":"","pid":901,"agent":"grok-build","evidence":[],"acknowledged":\#(acked),"explain":{"what":"w","disposition":{"state":"\#(disposition)","text":"t","why":""},"actions":[],"assessment":{"evidence_basis":[],"risk":"\#(risk)","control":"unknown","residual_risk":"unknown","review_state":"unreviewed","reason":"r","limits":[]}}}"#
        return try JSONDecoder().decode(FlagModel.self, from: Data(json.utf8))
    }

    private func posture(_ state: String, _ summary: String) -> PostureModel {
        PostureModel(state: state, needsYou: state == "all-clear" ? 0 : 1, summary: summary, connected: true)
    }

    func testPostureAssessmentIsVisibleWithoutASeparateFlagRead() throws {
        let raw = #"{"state":"critical","needs_you":1,"summary":"Exposure and control outcome are unknown.","connected":true,"items":[{"kind":"review","id":"review","title":"Recorded finding","severity":3,"assessment":{"evidence_basis":[],"risk":"unknown","control":"unknown","residual_risk":"unknown","review_state":"unreviewed","reason":"Exposure and control outcome are unknown.","limits":["Delivery is not established."]}}]}"#
        let s = state(flags: [])
        s.seedPostureForTesting(try JSONDecoder().decode(PostureModel.self, from: Data(raw.utf8)))
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "Urgent review")
        XCTAssertTrue(hero.flagLines.contains { $0.contains("Risk unknown") })
        XCTAssertTrue(hero.flagLines.contains { $0.contains("Control outcome unknown") })
        XCTAssertTrue(hero.flagLines.contains("Delivery is not established."))
        XCTAssertEqual(hero.buttonLabel, "Open in console")
    }

    func testHeroUsesTheHeadlineFindingInsteadOfAnotherNewerFlag() throws {
        let s = state(flags: [served("newer", disposition: "critical", text: "Act now"), served("headline", disposition: "critical", text: "Act now")])
        let raw = #"{"state":"critical","needs_you":2,"summary":"Headline finding","connected":true,"items":[{"kind":"flag","id":"headline","title":"Headline finding","severity":3}]}"#
        s.seedPostureForTesting(try JSONDecoder().decode(PostureModel.self, from: Data(raw.utf8)))
        XCTAssertEqual(ConsoleView(state: s, scrollable: false).heroModel.flag?.id, "headline")
    }

    func testAssessmentOverridesLegacyBenignAndReviewDoesNotEraseRisk() throws {
        let data = Data(#"{"id":"assessed","rule":"sensitive-read-then-connect","severity":3,"ts":"","pid":901,"agent":"grok-build","evidence":[],"acknowledged":true,"explain":{"what":"Sensitive tool read.","disposition":{"state":"benign-likely","text":"Likely benign","why":""},"actions":[{"id":"allow-host","label":"Allow","consequence":"","method":"POST","path":"/allowlist","recommended":true}],"assessment":{"evidence_basis":["model-visible-read"],"risk":"critical","control":"unknown","residual_risk":"model-exposure","review_state":"reviewed","reason":"Model-visible sensitive read.","limits":["Transmission not established."],"advice":{"assessment":"benign","confidence":0.99,"rationale":"Routine traffic."}}}}"#.utf8)
        let flag = try JSONDecoder().decode(FlagModel.self, from: data)
        let lines = ConsoleView.HeroModel(icon: "", color: .bad, title: "", subtitle: "", flag: flag, action: nil).flagLines
        XCTAssertTrue(lines.contains { $0.contains("Critical risk") })
        XCTAssertTrue(lines.contains { $0.contains("Reviewed") })
        XCTAssertTrue(lines.contains { $0.contains("Model exposure") })
        XCTAssertTrue(lines.contains { $0.contains("Control outcome unknown") })
        XCTAssertTrue(lines.contains { $0.contains("Advisor opinion") })
        XCTAssertFalse(lines.contains("Likely benign"))
        XCTAssertEqual(AppState.heroAction(for: flag), .openConsole(tab: "findings"), "conflicting advice must not recommend a permission change")
        let s = state(flags: [flag])
        XCTAssertFalse(s.shouldNotify(for: flag), "reviewed evidence remains in history without paging again")
        XCTAssertEqual(AppState.flagsSignature([flag]), AppState.flagsSignature([flag]), "unchanged assessment must not cause render churn")
    }

    func testReviewedFlagsDoNotDemandReview() {
        // 20 sev-2 flags, ALL acknowledged → no flag in the hero.
        let s = state(flags: (1...20).map { flag(id: "f\($0)", sev: 2, acked: true) })
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "No pending decisions")
        XCTAssertNil(hero.flag)
        XCTAssertNil(hero.action)
    }

    /// A severity-3 flag whose observed risk is high is not a hero flag; the hero follows posture.
    func testBenignLikelyFlagIsNotHeroFlag() throws {
        let s = state(flags: [try assessed("b1", risk: "high", disposition: "benign-likely")])
        s.seedPostureForTesting(posture("attention", "No decisions pending. Monitoring coverage needs attention."))
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertNotEqual(hero.title, "Urgent review")
        XCTAssertEqual(hero.title, "Needs a look")
        XCTAssertEqual(hero.color, .warn)
        XCTAssertNil(hero.flag)
    }

    /// A critical served flag names itself in the hero and runs its recommended action in place.
    func testCriticalServedFlagIsHeroFlag() {
        let s = state(flags: [served("c1", disposition: "critical", text: "Act now", rec: "allow-host")])
        s.seedPostureForTesting(posture("critical", "Agent read a secret, then connected out — act now."))
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.flag?.id, "c1")
        XCTAssertEqual(hero.flagLines, ["Agent read a secret, then connected out",
                                        "Grok Build read a sensitive file, then reached api.example.com.",
                                        "Act now"])
        XCTAssertEqual(hero.buttonLabel, "Allow api.example.com for grok-build")
        guard case .perform(let a) = hero.action else {
            XCTFail("recommended allow-host must run in place")
            return
        }
        XCTAssertEqual(a.id, "allow-host")
        XCTAssertEqual(ConsoleView.actionHelp(hero.action!), "c-allow-host")
    }

    func testPostureCriticalStylesCritical() {
        let s = state(flags: [served("c1", disposition: "critical", text: "Act now")])
        s.seedPostureForTesting(posture("critical", "Agent read a secret, then connected out — act now."))
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "Urgent review")
        XCTAssertEqual(hero.color, .bad)
        XCTAssertEqual(hero.icon, "exclamationmark.shield.fill")
        XCTAssertEqual(hero.subtitle, "Agent read a secret, then connected out — act now.")
        XCTAssertEqual(hero.buttonLabel, "Open in console")
    }

    /// Nothing to look at: no hero card, only the purple status icon.
    func testAllClearHidesHero() {
        let s = state(flags: [])
        s.seedPostureForTesting(posture("all-clear", "All clear — agents monitored, no action needed."))
        XCTAssertFalse(ConsoleView(state: s, scrollable: false).showsHero)
        XCTAssertFalse(s.needsAttention)

        s.isPaused = true
        XCTAssertTrue(ConsoleView(state: s, scrollable: false).showsHero, "paused still says so")
    }

    func testAttentionOrTopFlagShowsHero() {
        let attention = state(flags: [])
        attention.seedPostureForTesting(posture("attention", "No decisions pending. Monitoring coverage needs attention."))
        XCTAssertTrue(ConsoleView(state: attention, scrollable: false).showsHero)

        let flagged = state(flags: [flag(id: "f1", sev: 3, acked: false)])
        flagged.seedPostureForTesting(posture("all-clear", "All clear — agents monitored, no action needed."))
        XCTAssertNotNil(flagged.heroFlag)
        XCTAssertTrue(ConsoleView(state: flagged, scrollable: false).showsHero)
    }

    func testWarningFlagIsNotHeroFlag() {
        let warned = state(flags: [flag(id: "w1", sev: 2, acked: false)])
        warned.seedPostureForTesting(posture("all-clear", "All clear — agents monitored, no action needed."))
        XCTAssertNil(warned.heroFlag)
        XCTAssertFalse(ConsoleView(state: warned, scrollable: false).showsHero)
    }

    func testNoPendingDecisionsDoesNotClaimProtection() {
        let s = state(flags: [])
        s.seedPostureForTesting(posture("all-clear", "All clear — agents monitored, no action needed."))
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "No pending decisions")
        XCTAssertEqual(hero.color, .ok)
        XCTAssertEqual(hero.subtitle, "All clear — agents monitored, no action needed.")
    }

    /// Only a critical observed risk is a hero flag, whatever the list order,
    /// the legacy disposition or the review state.
    func testHeroFlagIsOnlyServedCritical() throws {
        let s = state(flags: [try assessed("b", risk: "high", disposition: "benign-likely"),
                              try assessed("w", risk: "review", disposition: "warning"),
                              try assessed("c", risk: "critical", disposition: "benign-likely"),
                              try assessed("a", risk: "critical", disposition: "acknowledged", acked: true)])
        XCTAssertEqual(s.heroFlag?.id, "c")
        let noCritical = state(flags: [try assessed("b", risk: "high", disposition: "benign-likely"),
                                       try assessed("w", risk: "review", disposition: "warning")])
        XCTAssertNil(noCritical.heroFlag)
    }

    func testPickerAllowHostPerforms() {
        guard case .perform(let a) = AppState.heroAction(for: served("f", disposition: "benign-likely", text: "x", rec: "allow-host")) else {
            XCTFail("allow-host must perform")
            return
        }
        XCTAssertEqual(a.id, "allow-host")
        XCTAssertEqual(a.path, "/allowlist")
    }

    func testPickerKillOpensConsole() {
        let kill = FlagExplainAction(id: "kill", label: "Stop grok-build", consequence: "", method: "POST",
                                     path: "/kill", body: ["pid": .int(901)], recommended: true)
        let f = FlagModel(id: "k", rule: "proxy-secret-leak", severity: 3, ts: "", pid: 901, agent: "grok-build", evidence: [],
                          explain: FlagExplain(what: "w", disposition: FlagDisposition(state: "critical", text: "Act now", why: ""),
                                               actions: [kill]))
        XCTAssertEqual(AppState.heroAction(for: f), .openConsole(tab: "findings"))
    }

    func testPickerNoRecommendationOpensConsole() {
        XCTAssertEqual(AppState.heroAction(for: served("n", disposition: "warning", text: "Needs a look")),
                       .openConsole(tab: "findings"))
        XCTAssertEqual(AppState.heroAction(for: flag(id: "old", sev: 3, acked: false)), .openConsole(tab: "findings"))
    }

    func testWarningFlagWithoutPostureQueuesNothing() {
        let s = state(flags: [flag(id: "f1", sev: 2, acked: false), flag(id: "f2", sev: 2, acked: true)])
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "No pending decisions")
        XCTAssertNil(hero.flag)
    }

    func testCriticalUnactedWithoutPostureStillEscalates() {
        let s = state(flags: [flag(id: "f1", sev: 3, acked: false)])
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "Urgent review")
        XCTAssertEqual(hero.buttonLabel, "Open in console")
    }

    // MARK: status-icon sync

    private func incident(_ id: String, status: String) -> IncidentReportModel {
        IncidentReportModel(id: id, flagId: "flag-\(id)", pid: 901, agent: "grok-build",
                            timestamp: "", rule: "proxy-secret-leak", summary: "s",
                            risk: "CRITICAL", touchedFiles: [], connections: [],
                            rotateList: [], workflow: IncidentWorkflowModel(status: status))
    }

    /// Regression: the menu-bar status icon keyed on raw flags/incidents, so an
    /// acknowledged flag or resolved incident kept the warning lit forever —
    /// "the menu bar warning is always there no matter what". It must read the
    /// same predicate as the hero and console.
    func testNeedsAttentionIgnoresAcknowledgedAndResolved() {
        let acked = AppState.previewFlagsAndIncidents([flag(id: "f1", sev: 3, acked: true)], [])
        XCTAssertFalse(acked.needsAttention, "an acknowledged critical must clear the warning")

        let resolved = AppState.previewFlagsAndIncidents([], [incident("i1", status: "resolved")])
        XCTAssertFalse(resolved.needsAttention, "a resolved incident must clear the warning")

        let open = AppState.previewFlagsAndIncidents([], [incident("i2", status: "open")])
        XCTAssertTrue(open.needsAttention, "an open incident must keep the warning")

        let liveCritical = AppState.previewFlagsAndIncidents([flag(id: "f2", sev: 3, acked: false)], [])
        XCTAssertTrue(liveCritical.needsAttention, "an unacted critical must keep the warning")
    }

    /// Acknowledged criticals must not resurface in the hero either — the hero
    /// and the status icon share the unactedCriticals predicate.
    func testAcknowledgedCriticalDoesNotEscalateHero() {
        let s = state(flags: [flag(id: "f1", sev: 3, acked: true)])
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "No pending decisions", "acked critical must not say Action needed")
    }

    func testResolvedIncidentDoesNotEscalateHero() {
        let s = AppState.previewFlagsAndIncidents([], [incident("i1", status: "resolved")])
        let hero = ConsoleView(state: s, scrollable: false).heroModel
        XCTAssertEqual(hero.title, "No pending decisions", "resolved incident must not say Action needed")
    }

    // MARK: session cards summary

    /// The reported lie: the Sessions header showed `activeAgentCount` (43
    /// agent families) while the "+N more" line counted the flattened row
    /// list (46 rows), so the two numbers on the same section disagreed
    /// whenever a family had children. Both now come from one row count.
    func testSessionCardsSummaryUsesOneRowCountForBothNumbers() {
        let summary = ConsoleView.sessionCardsSummary(rowCount: 46, maxCards: 3)
        XCTAssertEqual(summary.headerCount, 46)
        XCTAssertEqual(summary.overflowCount, 43)
    }

    func testSessionCardsSummaryHasNoOverflowWhenRowsFit() {
        let summary = ConsoleView.sessionCardsSummary(rowCount: 2, maxCards: 3)
        XCTAssertEqual(summary.headerCount, 2)
        XCTAssertEqual(summary.overflowCount, 0)
    }

    // MARK: all-clear empty state, headroom, and relative time polish

    func testAllClearModelAppearsOnlyWhenConnectedWithEmptyBody() async throws {
        let stub = StubDaemonClient()
        stub.status = StatusResponse(
            running: true, uptime: "5m", activeAgents: 0, agents: [],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 0,
            firewallStats: ["anthropic-key": RuleStatModel(wouldBlock: 0, blocked: 1, legit: 4, mode: "block")]
        )
        let state = AppState(client: stub)
        XCTAssertNil(ConsoleView(state: state, scrollable: false).allClearModel, "disconnected must show hero, not all-clear")

        await state.performFetch()
        let clear = try XCTUnwrap(ConsoleView(state: state, scrollable: false).allClearModel)
        XCTAssertEqual(clear.title, "No pending decisions")
        XCTAssertTrue(clear.statusLine.contains("0 agents monitored"))
        XCTAssertTrue(clear.statusLine.contains("firewall enforcing"))
        XCTAssertTrue(clear.statusLine.contains("updated"))

        let renderer = ImageRenderer(content: ConsoleView(state: state, scrollable: false))
        renderer.scale = 2.0
        let img = try XCTUnwrap(renderer.nsImage)
        XCTAssertGreaterThan(img.size.height, 80)

        state.isPaused = true
        XCTAssertNil(ConsoleView(state: state, scrollable: false).allClearModel, "paused must hide all-clear")
        state.isPaused = false

        stub.status = StatusResponse(
            running: true, uptime: "5m", activeAgents: 1,
            agents: [AgentSummaryModel(pid: 12, name: "claude", cwd: "/tmp/app")],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 0, firewallStats: nil
        )
        await state.performFetch()
        XCTAssertNil(ConsoleView(state: state, scrollable: false).allClearModel, "active sessions replace all-clear")
    }

    func testHeadroomLabelIncludesStateWordOnConstrainedAndCritical() {
        let healthy = HostPressureModel(availableMemoryBytes: 8 * 1024 * 1024 * 1024, headroomScore: 72, capacity: "healthy")
        let healthyLabel = ConsoleView.headroomLabel(for: healthy)
        XCTAssertTrue(healthyLabel.contains("Headroom 72"), healthyLabel)
        XCTAssertFalse(healthyLabel.contains("Constrained"))
        XCTAssertFalse(healthyLabel.contains("Critical"))

        let constrained = HostPressureModel(availableMemoryBytes: 2 * 1024 * 1024 * 1024, headroomScore: 38, capacity: "constrained")
        XCTAssertEqual(ConsoleView.headroomLabel(for: constrained), "Headroom 38 · Constrained")

        let critical = HostPressureModel(availableMemoryBytes: 512 * 1024 * 1024, headroomScore: 11, capacity: "critical")
        XCTAssertEqual(ConsoleView.headroomLabel(for: critical), "Headroom 11 · Critical")
    }

    func testNowAndSubSecondRecencyMarkSessionActive() {
        let now = Date(timeIntervalSince1970: 1_790_000_000)
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let isoSubSecond = fmt.string(from: now.addingTimeInterval(-0.2))
        let seenSubSecond = relativeTime(isoSubSecond, now: now)
        XCTAssertEqual(seenSubSecond, "now")
        XCTAssertTrue(ConsoleView.isWorkingRelativeTime(seenSubSecond))
        XCTAssertTrue(ConsoleView.isWorkingRelativeTime("14s"))
        XCTAssertFalse(ConsoleView.isWorkingRelativeTime("1m"))
        XCTAssertFalse(ConsoleView.isWorkingRelativeTime(nil))
    }
}
