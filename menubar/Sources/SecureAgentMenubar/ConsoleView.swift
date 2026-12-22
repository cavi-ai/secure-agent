import SwiftUI

/// The menu-bar popover: glance and act, nothing more. 340pt wide.
///
/// The console is the product; this surface answers "are my agents okay, and
/// does anything need me right now" and gets out of the way. Drill-downs
/// (agent sort, family trees, subagent nesting, flag/incident/process sheets)
/// live in the web console — a 340×420 popover doing a work surface's job was
/// the audited complexity. What stays: the posture hero with the top finding
/// and its recommended action, any collector/error banner, the pending guard
/// decision inline, up to three session cards with a live heartbeat, and the
/// button that opens the console.
@MainActor
struct ConsoleView: View {
    @ObservedObject var state: AppState
    @ObservedObject private var supervisor = DaemonSupervisor.shared
    /// Preview/snapshot renderers don't lay out ScrollView content; set false
    /// to render the sections in a plain stack for snapshots.
    var scrollable: Bool = true

    /// How many session cards the glance shows. Three is enough to answer
    /// "what is running" without becoming a list.
    private let maxSessionCards = 3
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header
            Divider()
            if scrollable {
                ScrollView { sections.padding(16) }.frame(maxHeight: 420)
            } else {
                sections.padding(16)
            }
            Divider()
            footer
        }
        .frame(width: 340)
        .confirmationDialog(
            "Terminate session?",
            isPresented: Binding(get: { state.terminateConfirmation != nil }, set: { if !$0 { state.terminateConfirmation = nil } }),
            titleVisibility: .visible,
            presenting: state.terminateConfirmation
        ) { target in
            Button("Terminate session", role: .destructive) {
                state.confirmTerminate(target)
            }
            Button("Cancel", role: .cancel) { state.terminateConfirmation = nil }
        } message: { target in
            Text("Send a terminate signal to \(target.title) and its child processes?")
        }
    }

    // MARK: sections

    private var sections: some View {
        VStack(alignment: .leading, spacing: 20) {
            if let err = state.lastError { banner(err, icon: "exclamationmark.triangle.fill", tint: .warn) }
            if let notice = state.advisorNotice { advisorNoticeBanner(notice) }
            if let abandoned = state.abandonedCollectors, !abandoned.isEmpty {
                collectorBanner(abandoned)
            }
            if showsHero { hero }
            if let pending = state.pendingGuard, state.connected { guardDecisionCard(pending) }
            if let notice = state.guardRequestNotice { Text(notice).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
            if let result = state.guardResult { guardResultCard(result) }
            if let result = actionResultModel { actionResultCard(result) }
            if !state.agentRoots.isEmpty { sessionCards }
            if let item = activeRemediation {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Incident remediation · \(item.incident.agent)").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                    Text(item.remediation.summary).font(.subheadline).fixedSize(horizontal: false, vertical: true)
                    Button("Review remediation") { state.openDashboard(destination: .incident(id: item.incident.id, sessionID: item.incident.sessionId)) }.font(.subheadline)
                }
            }
            if let result = state.resources?.interventions?.last {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Last resource action").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                    Text(result.summary).font(.subheadline).fixedSize(horizontal: false, vertical: true)
                    if let error = result.error { Text(error).font(.subheadline).foregroundStyle(Color.warn) }
                }
                .help("Observed effects do not establish recovery or task completion.")
            }
            if let clear = allClearModel {
                allClearBlock(clear)
            }
        }
    }

    private var activeRemediation: (incident: IncidentReportModel, remediation: IncidentRemediationModel)? {
        guard let incident = state.incidents.first(where: { $0.remediation?.steps.contains { $0.status == "reported" } == true }),
              let remediation = incident.remediation else { return nil }
        return (incident, remediation)
    }

    struct AllClearModel: Equatable {
        let title: String
        let statusLine: String
    }

    var allClearModel: AllClearModel? {
        guard state.connected, !state.isPaused, !showsHero,
              state.pendingGuard == nil,
              state.agentRoots.isEmpty,
              state.lastError == nil,
              state.advisorNotice == nil,
              state.abandonedCollectors?.isEmpty != false,
              state.guardRequestNotice == nil,
              state.guardResult == nil,
              actionResultModel == nil,
              activeRemediation == nil,
              state.resources?.interventions?.last == nil else {
            return nil
        }
        return AllClearModel(
            title: "No pending decisions",
            statusLine: Self.allClearStatusLine(
                agentCount: state.activeAgentCount,
                isEnforcing: state.isEnforcing,
                lastRefreshedAt: state.lastRefreshedAt
            )
        )
    }

    static func allClearStatusLine(agentCount: Int, isEnforcing: Bool, lastRefreshedAt: Date?, now: Date = Date()) -> String {
        let monitored = "\(agentCount) agent\(agentCount == 1 ? "" : "s") monitored · firewall \(isEnforcing ? "enforcing" : "monitoring")"
        guard let lastRefreshedAt else { return monitored }
        let age = relativeTime(from: lastRefreshedAt, now: now)
        let refreshLabel = age == "now" ? "updated just now" : "updated \(age) ago"
        return "\(monitored) · \(refreshLabel)"
    }

    private func allClearBlock(_ model: AllClearModel) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "checkmark.shield.fill")
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(Color.ok)
                .frame(width: 34, height: 34)
                .background(Color.ok.opacity(0.14))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            VStack(alignment: .leading, spacing: 2) {
                Text(model.title)
                    .font(.callout.weight(.semibold))
                Text(model.statusLine)
                    .font(.subheadline)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.ok.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .help("No pending decisions or active alerts. Zero queued items is not a safety verdict.")
    }

    /// A shared banner row: icon, message, optional action.
    private func banner(_ message: String, icon: String, tint: Color) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: icon).font(.system(size: 11)).foregroundStyle(tint)
            Text(message).font(.subheadline).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.10))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    /// A collector the supervisor gave up on is the honest "why are
    /// transcripts thin / is this even monitoring" answer — silence otherwise
    /// reads as working.
    private func collectorBanner(_ collectors: [HealthModel]) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            ForEach(collectors) { h in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "waveform.path.ecg")
                        .font(.system(size: 11)).foregroundStyle(Color.warn)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(h.name) collector stopped — \(h.lastError ?? "repeated failures")")
                            .font(.subheadline).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(esloggerHint(for: h))
                            .font(.subheadline).foregroundStyle(.tertiary)
                    }
                    Spacer(minLength: 0)
                    if h.name == "eslogger" {
                        // The writer is the root LaunchDaemon — restarting the
                        // menu bar app cannot help. The fix lives on the
                        // Setup & Permissions card (install/repair/grant).
                        Button { OnboardingWindowController.shared.show() } label: {
                            Text("Fix").font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.bordered).controlSize(.mini).tint(Color.brand)
                    } else {
                        Button { DaemonSupervisor.shared.restart(); state.refresh() } label: {
                            Text("Retry").font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.bordered).controlSize(.mini).tint(Color.brand)
                    }
                }
                .padding(10)
                .background(Color.warn.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
        }
    }

    /// The fix that actually applies to this collector. eslogger is written
    /// by the root LaunchDaemon now — "restart the app" and FDA advice are
    /// both dead ends; the ES card on the Setup & Permissions window owns
    /// the real flow (install → repair → grant).
    private func esloggerHint(for h: HealthModel) -> String {
        if h.name == "eslogger" {
            return "File telemetry runs as a root service. Open Setup & Permissions to repair or grant its one permission."
        }
        return "Restart the app after granting Full Disk Access to retry."
    }

    /// Advisor lifecycle feedback ("verdict updated", "advisor offline") —
    /// dismissable, auto-clears so it doesn't become its own noise source.
    private func advisorNoticeBanner(_ notice: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "brain")
                .font(.system(size: 11)).foregroundStyle(Color.brand)
            Text(notice)
                .font(.subheadline).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
            Button { state.clearAdvisorNotice() } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 9, weight: .bold))
                    .frame(minWidth: 22, minHeight: 22)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(.tertiary)
            .accessibilityLabel("Dismiss notice")
            .help("Dismiss notice")
        }
        .padding(10)
        .background(Color.brand.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .task(id: notice) {
            // Auto-clear after 12s: a notice that lingers becomes noise.
            try? await Task.sleep(nanoseconds: 12_000_000_000)
            state.clearAdvisorNotice(matching: notice)
        }
    }

    // MARK: hero

    /// What the hero renders. State, color and icon come from /posture; the
    /// flag block is the top unacted flag by served disposition.
    struct HeroModel {
        let icon: String
        let color: Color
        let title: String
        let subtitle: String
        let flag: FlagModel?
        let action: AppState.HeroAction?
        var item: PostureItemModel? = nil

        /// Served title, then `explain.what`, then the disposition text.
        var flagLines: [String] {
            if let item, let assessment = item.assessment {
                return ([item.title] + assessment.summaryLines).filter { $0 != subtitle }
            }
            guard let flag else { return [] }
            let title = (flag.title?.isEmpty == false) ? flag.title! : flag.rule
            let assessment = flag.explain?.assessment
            let observation = assessment == nil ? (flag.explain?.what ?? "") : ""
            return ([title, observation] + (assessment?.summaryLines ?? [flag.explain?.disposition.text ?? ""]))
                .filter { !$0.isEmpty }
        }

        var buttonLabel: String? {
            switch action {
            case .perform(let a): return a.label
            case .openConsole: return "Open in console"
            case nil: return nil
            }
        }
    }

    private var hero: some View {
        let m = heroModel
        return VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 12) {
                Image(systemName: m.icon)
                    .font(.system(size: 20, weight: .semibold))
                    .foregroundStyle(m.color)
                    .frame(width: 38, height: 38)
                    .background(m.color.opacity(0.14))
                    .clipShape(RoundedRectangle(cornerRadius: 9))
                VStack(alignment: .leading, spacing: 2) {
                    Text(m.title).font(.title3.weight(.bold))
                    Text(m.subtitle).font(.subheadline).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            if let summary = state.posture?.validatedAttentionSummary,
               summary.buckets.contains(where: { $0.count + $0.coverageCount > 0 }) {
                VStack(alignment: .leading, spacing: 6) {
                    ForEach(summary.buckets, id: \.kind) { bucket in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(bucket.kind == "monitoring"
                                 ? "\(bucket.title): \(bucket.count + bucket.coverageCount) current problem\(bucket.count + bucket.coverageCount == 1 ? "" : "s")"
                                 : "\(bucket.title): \(bucket.count) queued")
                                .font(.subheadline.weight(.semibold))
                            if let first = bucket.first {
                                Text(first.title).font(.subheadline).foregroundStyle(.secondary)
                            }
                        }.fixedSize(horizontal: false, vertical: true)
                    }
                    Button("Review attention in console") { state.openDashboard(tab: "home") }
                        .buttonStyle(.bordered).controlSize(.small)
                        .help("Zero queued items is not a safety verdict.")
                }
            }
            if let flag = m.flag {
                heroFlagBlock(flag, lines: m.flagLines, action: m.action, label: m.buttonLabel)
            } else if let item = m.item {
                ForEach(Array(m.flagLines.enumerated()), id: \.offset) { _, line in
                    Text(line).font(.subheadline).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Button("Open in console") {
                    switch item.kind {
                    case "flag": state.openDashboard(destination: .flag(id: item.id, sessionID: nil))
                    case "incident": state.openDashboard(destination: .incident(id: item.id, sessionID: nil))
                    default: state.openDashboard(tab: "home")
                    }
                }
                .buttonStyle(.borderedProminent).tint(Color.brandAction).controlSize(.small)
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(m.color.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: m.title)
    }

    private func heroFlagBlock(_ flag: FlagModel, lines: [String], action: AppState.HeroAction?, label: String?) -> some View {
        let run = state.inPlaceAction?.flagID == flag.id ? state.inPlaceAction : nil
        return VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(lines.enumerated()), id: \.offset) { i, line in
                Text(line)
                    .font(i == 0 ? .callout.weight(.semibold) : .subheadline)
                    .foregroundStyle(i == 0 ? AnyShapeStyle(.primary) : AnyShapeStyle(.secondary))
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let action, let label, state.connected {
                Button {
                    switch action {
                    case .perform(let a):
                        Task { await state.performInPlace(a, on: flag) }
                    case .openConsole:
                        state.openDashboard(destination: .flag(id: flag.id, sessionID: flag.sessionId))
                    }
                } label: {
                    Text(label).font(.subheadline.weight(.semibold))
                        .lineLimit(2).multilineTextAlignment(.leading)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .buttonStyle(.borderedProminent).tint(Color.brandAction).controlSize(.small)
                .disabled(Self.actionIsDisabled(action, phase: run?.phase))
                .help(Self.actionHelp(action))
            }
            if case .perform = action {
                Button { state.openDashboard(destination: .flag(id: flag.id, sessionID: flag.sessionId)) } label: {
                    Text("Open console").font(.subheadline).foregroundStyle(Color.brand)
                }
                .buttonStyle(.plain)
            }
        }
    }

    struct ActionResultModel {
        let flagID: String
        let sessionID: String?
        let findingTitle: String
        let actionLabel: String
        let heading: String
        let detail: String
        let color: Color
        let evidenceLines: [String]
        let canDismiss: Bool
    }

    static func actionIsDisabled(_ action: AppState.HeroAction, phase: AppState.InPlaceAction.Phase?) -> Bool {
        if case .perform = action { return phase?.keepsButtonDisabled ?? false }
        return false
    }

    /// Feedback belongs to the acted-on finding, even when the hero advances.
    var actionResultModel: ActionResultModel? {
        guard let run = state.inPlaceAction, !state.inPlaceResultHidden else { return nil }
        let heading: String
        let detail: String
        let color: Color
        switch run.phase {
        case .running:
            heading = "Applying action"
            detail = run.action.label
            color = .brand
        case .done:
            heading = "Action applied"
            detail = run.action.label
            color = .ok
        case .doneWithWarning(let message):
            heading = "Action applied; review unconfirmed"
            detail = message
            color = .warn
        case .failed(let message):
            heading = "Action not confirmed"
            detail = message
            color = .bad
        }
        let current = heroModel
        let evidenceIsShown = current.flag?.id == run.flagID && (current.item?.assessment ?? current.flag?.explain?.assessment) == run.assessment
        return ActionResultModel(flagID: run.flagID, sessionID: run.sessionID, findingTitle: run.findingTitle, actionLabel: run.action.label,
            heading: heading, detail: detail, color: color, evidenceLines: evidenceIsShown ? [] : run.assessment?.summaryLines ?? [],
            canDismiss: run.phase != .running)
    }

    private func actionResultCard(_ result: ActionResultModel) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top) {
                Text(result.heading).font(.subheadline.weight(.semibold)).foregroundStyle(result.color)
                Spacer(minLength: 0)
                if result.canDismiss {
                    Button { state.dismissInPlaceResult() } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 9, weight: .bold))
                            .frame(minWidth: 22, minHeight: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                    .accessibilityLabel("Close action result")
                    .help("Close action result")
                }
            }
            Text(result.findingTitle).font(.subheadline.weight(.semibold))
            Text(result.actionLabel).font(.subheadline)
            if result.detail != result.actionLabel { Text(result.detail).font(.subheadline) }
            if !result.evidenceLines.isEmpty {
                Text("Evidence before this action").font(.subheadline.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(Array(result.evidenceLines.enumerated()), id: \.offset) { _, line in
                    Text(line).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            if state.connected {
                Button("View finding") {
                    state.openDashboard(destination: .flag(id: result.flagID, sessionID: result.sessionID))
                }
                .buttonStyle(.plain).font(.subheadline).foregroundStyle(Color.brand)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(result.color.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    static func actionHelp(_ action: AppState.HeroAction) -> String {
        switch action {
        case .perform(let a): return a.consequence
        case .openConsole: return "Open this finding in the web console"
        }
    }

    // Internal (not private) so the hero regression tests can drive it.
    var heroModel: HeroModel {
        if state.isPaused {
            return HeroModel(icon: "pause.circle.fill", color: .secondary, title: "Paused",
                             subtitle: "Alerts silenced — agents still run, decisions still prompt",
                             flag: nil, action: nil)
        }
        if !state.connected {
            return HeroModel(icon: "shield.slash", color: .secondary, title: "Disconnected",
                             subtitle: "Not monitoring — the daemon is unreachable",
                             flag: nil, action: nil)
        }
        let top = state.heroFlag
        let item = state.posture?.criticalItem
        let action = top.map(AppState.heroAction(for:)) ?? (item == nil ? nil : .openConsole(tab: "home"))
		if let warning = state.staleDataWarning, state.posture?.state != "critical" {
			return HeroModel(icon: "exclamationmark.triangle.fill", color: .warn, title: "Monitoring data is stale",
						 subtitle: warning, flag: top, action: action)
		}
        let summary = state.posture?.summary ?? ""
        let subtitle = Self.postureSubtitle(summary.isEmpty ? monitoredLine : summary, warning: state.staleDataWarning)
        switch state.posture?.state ?? fallbackPostureState {
        case "critical":
            return HeroModel(icon: "exclamationmark.shield.fill", color: .bad, title: "Urgent review",
                             subtitle: subtitle, flag: top, action: action, item: item)
        case "attention":
            return HeroModel(icon: "exclamationmark.triangle.fill", color: .warn, title: "Needs a look",
                             subtitle: subtitle, flag: top, action: action)
        default:
            return HeroModel(icon: "checkmark.shield.fill", color: .ok, title: "No pending decisions",
                             subtitle: subtitle, flag: top, action: action)
        }
    }

    static func postureSubtitle(_ summary: String, warning: String?) -> String {
        guard let warning else { return summary }
        return "Last known observations. \(warning) \(summary)"
    }

    /// The hero shows only when there is something to say: paused,
    /// disconnected, a posture other than all-clear, or a top flag. All clear
    /// has nothing to look at; the purple status icon says it.
    var showsHero: Bool {
        if state.isPaused || !state.connected { return true }
		if !state.staleSections.isEmpty { return true }
        return (state.posture?.state ?? fallbackPostureState) != "all-clear" || state.heroFlag != nil
    }

    /// Posture state before the first /posture answer arrives.
    private var fallbackPostureState: String {
        if !state.unresolvedIncidents.isEmpty || !state.unactedCriticals.isEmpty { return "critical" }
        return state.heroFlag == nil ? "all-clear" : "attention"
    }

    private var monitoredLine: String {
        let n = state.activeAgentCount
        return "\(n) agent\(n == 1 ? "" : "s") monitored · firewall \(state.isEnforcing ? "enforcing" : "monitoring")"
    }

    // MARK: guard decision (inline consent)

    private func guardResultCard(_ result: GuardDecisionResult) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(result.title).font(.callout.weight(.semibold))
            Text("\(result.request.verdict) · \(result.request.scope)").font(.subheadline)
            Text(result.detail).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Open session") {
                    state.openDashboard(tab: "sessions", destination: result.sessionID.flatMap { $0.isEmpty ? nil : .session($0) })
                }.help("Open the session and choose Results to inspect recorded answers and linked permissions")
                Button("Dismiss") { state.dismissGuardResult() }
            }.font(.subheadline)
        }.padding(10).frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.secondary.opacity(0.08)).clipShape(RoundedRectangle(cornerRadius: 8))
    }

    /// The pending guard decision, inline. The native NSAlert remains the
    /// always-on path (it fires even with the popover closed); when the
    /// operator has the popover open, this lets them decide without waiting on
    /// a modal. Return key is not bound here — denying stays the deliberate act.
    private func guardDecisionCard(_ p: GuardPending) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Image(systemName: "hand.raised.fill")
                    .font(.system(size: 12)).foregroundStyle(Color.warn)
                VStack(alignment: .leading, spacing: 1) {
                    Text(Self.guardPromptHeadline(p))
                        .font(.subheadline.weight(.semibold))
                        .fixedSize(horizontal: false, vertical: true)
                    Text(Self.guardPromptDetail(p))
                        .font(.subheadline).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if let advice = p.advisor {
                HStack(alignment: .top, spacing: 6) {
                    Image(systemName: Self.advisorSymbol(advice.recommendation))
                        .font(.system(size: 10)).foregroundStyle(Self.advisorColor(advice.recommendation))
                    Text("Advisor interpretation: \(advice.rationale)")
                        .font(.subheadline).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(6)
                .background(Self.advisorColor(advice.recommendation).opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }
            HStack(spacing: 6) {
                Button { Task { await state.resolvePendingGuard(id: p.id, verdict: "allow", scope: "once") } } label: {
                    Text("Allow Once").font(.subheadline.weight(.semibold))
                }.buttonStyle(.bordered).controlSize(.small).tint(.brand)
                    .help("Once answers only this request.")
				if let scopes = p.availableScopes, scopes.contains(where: { $0.kind != "once" }) {
					Menu("Future access") {
						ForEach(scopes.filter { $0.kind != "once" }) { choice in
							Button(choice.coversKind ? "\(choice.label): all \(GuardSendKind.label(p.categories) ?? "sends of this kind")" : choice.label) {
								Task { await state.resolvePendingGuard(id: p.id, verdict: "allow", scope: choice.kind, expiry: choice.expiry, category: choice.coversKind) }
							}
						}
					}.controlSize(.small)
				}
                Button { Task { await state.resolvePendingGuard(id: p.id, verdict: "deny", scope: "once") } } label: {
                    Text("Deny").font(.subheadline.weight(.semibold))
                }.buttonStyle(.borderedProminent).controlSize(.small).tint(.bad)
            }
            Button("Inspect session") { state.inspectPendingGuard(id: p.id) }
                .font(.subheadline).buttonStyle(.bordered).controlSize(.small)
                .disabled(p.sessionID?.isEmpty != false || state.dashboardUnavailableReason != nil)
                .help(p.sessionID?.isEmpty == false ? state.dashboardUnavailableReason ?? "Open this session without answering; its timeout continues." : "Session identity unavailable")
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.warn.opacity(0.10))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    // MARK: session cards

    /// Up to three sessions with a live heartbeat. The full board, sorts and
    /// trees live in the console.
    private var sessionCards: some View {
        let rows = state.sessionBoardRows(sortedBy: .lastActivity)
        let summary = Self.sessionCardsSummary(rowCount: rows.count, maxCards: maxSessionCards)
        return VStack(alignment: .leading, spacing: 8) {
            sectionHeader("Sessions", trailing: "\(summary.headerCount)")
            ForEach(rows.prefix(maxSessionCards)) { row in
                sessionCard(row)
            }
            if summary.overflowCount > 0 {
                Button { state.openDashboard(tab: "sessions") } label: {
                    Text("+ \(summary.overflowCount) more — open the console")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.secondary)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
    }

    /// The header count and the "+N more" overflow both derive from the same
    /// row count. Before this, the header showed `activeAgentCount` (agent
    /// families — 43) while the overflow math used the flattened row count
    /// (46 rows), so the two numbers on the same section disagreed whenever
    /// a family had children.
    static func sessionCardsSummary(rowCount: Int, maxCards: Int) -> (headerCount: Int, overflowCount: Int) {
        (rowCount, max(0, rowCount - maxCards))
    }

    /// One session card: harness glyph, project@branch-ish label, elapsed,
    /// memory, a heartbeat that actually moves, and terminate. Tapping opens
    /// the same durable session in the console.
    private func sessionCard(_ row: AppState.AgentRow) -> some View {
        let agent = row.agent
        let rss = row.familyRSSBytes.flatMap(ByteCount.short)
        let seen = relativeTime(row.familyLastSeenAt ?? agent.lastSeenAt ?? "")
        let working = Self.isWorkingRelativeTime(seen)
        return HStack(spacing: 8) {
            Button { state.openDashboard(tab: "sessions", destination: ConsoleDestination.session(for: agent)) } label: {
                HStack(spacing: 8) {
                    AgentIdentity.tile(agent.name, size: 18, fontSize: 9)
                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 5) {
                            Text(agent.cardTitle)
                                .font(.callout.weight(.semibold))
                                .lineLimit(1).truncationMode(.middle)
                            HeartbeatDot(active: working)
                        }
                        HStack(spacing: 6) {
                            Text(agent.name).font(.subheadline).foregroundStyle(.secondary)
                            if !agent.repoBranch.isEmpty {
                                Text(agent.repoBranch).font(.system(.subheadline, design: .monospaced)).foregroundStyle(.tertiary)
                                    .lineLimit(1).truncationMode(.middle)
                            }
                            if let seen { Text(seen).font(.system(.subheadline, design: .monospaced)).foregroundStyle(working ? Color.ok : Color.tertiaryText) }
                            if let rss { Text(rss).font(.system(.subheadline, design: .monospaced)).foregroundStyle(.tertiary) }
                            if agent.isOrphanLike {
                                Image(systemName: "questionmark.square").font(.system(size: 8)).foregroundStyle(Color.warn)
                                    .help("parent already exited")
                            }
                        }
                    }
                    Spacer(minLength: 0)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("Open \(agent.name) session in \(agent.cardTitle)")
            .help(agent.sessionID?.isEmpty == false ? "Open this session in the console" : "Session identity unavailable — open the session list")
            let canIdentifyProcess = agent.startedAt?.isEmpty == false
            Button {
                if let startedAt = agent.startedAt, !startedAt.isEmpty {
                    state.requestTerminate(TerminateTarget(pid: agent.pid, startedAt: startedAt, title: agent.cardTitle))
                }
            } label: {
                Image(systemName: "stop.circle")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(Color.bad)
                    .frame(minWidth: 24, minHeight: 24)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!canIdentifyProcess)
            .accessibilityLabel("Terminate \(agent.name) session in \(agent.cardTitle)")
            .help(canIdentifyProcess ? "Terminate this session's process tree" : "Process identity unavailable")
        }
        .padding(8)
        .background(Color.primary.opacity(0.03))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .contentShape(Rectangle())
    }

    // MARK: header

    private var header: some View {
        HStack(spacing: 10) {
            AppBrandMark(size: 38)
            VStack(alignment: .leading, spacing: 1) {
                Text("Secure Agent").font(.title3.weight(.semibold))
                HStack(spacing: 5) {
                    Circle().fill(state.connected ? Color.ok : Color.bad).frame(width: 6, height: 6)
                    Text(state.statusText).font(.subheadline).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if state.connected {
                VStack(alignment: .trailing, spacing: 3) {
                    if let host = state.resources?.host {
                        let available = ByteCount.short(host.availableMemoryBytes)
                        Label(Self.headroomLabel(for: host), systemImage: "gauge.with.dots.needle.33percent")
                            .font(.system(.subheadline, design: .rounded, weight: .semibold))
                            .monospacedDigit()
                            .foregroundStyle(host.capacity == "critical" ? Color.bad : host.capacity == "constrained" ? Color.warn : Color.ok)
                            .help("Machine headroom · \(available ?? "unknown") available · \(host.memoryPressure) memory pressure · \(host.thermalState) thermal · agents \(ByteCount.short(host.agentMemoryBytes) ?? "unavailable") · other apps \(ByteCount.short(host.nonAgentMemoryBytes) ?? "unavailable")")
                    }
                    if let mem = ByteCount.short(state.totalAgentMemory) {
                        Label(mem, systemImage: "memorychip")
                            .font(.system(.subheadline, design: .rounded, weight: .semibold))
                            .monospacedDigit()
                            .help("Total resident memory across all agent processes")
                    }
                }
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 11)
    }

    // MARK: footer

    private var footer: some View {
        VStack(spacing: 8) {
            if supervisor.gaveUpRestarting {
                // The restart limiter gave up: without this the popover just
                // says "Disconnected" forever with no way back.
                HStack(spacing: 8) {
                    Label("Daemon could not stay running and was left stopped", systemImage: "exclamationmark.octagon.fill")
                        .font(.subheadline).foregroundStyle(Color.bad)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button { supervisor.restart(); state.refresh() } label: {
                        Text("Restart").font(.subheadline.weight(.semibold))
                    }
                    .buttonStyle(.borderedProminent).tint(Color.brandAction).controlSize(.small)
                }
                .padding(10)
                .background(Color.bad.opacity(0.10))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            HStack(spacing: 8) {
                Button { openAgentTapped() } label: {
                    Label("Ask Agent", systemImage: "bubble.left.and.text.bubble.right")
                        .font(.callout.weight(.semibold))
                }
                .buttonStyle(.bordered).controlSize(.regular)
                .disabled(!state.connected || state.isEnablingConsole)
                .help("Open the local Agent chat in the console")
                .confirmationDialog(
                    "Turn on the local console for Agent chat?",
                    isPresented: $confirmEnableAgentConsole,
                    titleVisibility: .visible
                ) {
                    Button("Turn on & open Agent") { state.enableConsoleAndOpen(tab: "agent/chat") }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("The console runs on loopback and enables monitor-mode inspection of agent traffic.")
                }
                Button { openConsoleTapped() } label: {
                    if state.isEnablingConsole {
                        Label("Enabling…", systemImage: "hourglass").font(.callout.weight(.semibold))
                    } else {
                        Label("Open console", systemImage: "square.grid.2x2").font(.callout.weight(.semibold))
                    }
                }
                .buttonStyle(.borderedProminent).tint(Color.brandAction).controlSize(.regular)
                .disabled(!state.connected || state.isEnablingConsole)
                .help(consoleButtonHelp)
                .confirmationDialog(
                    "Turn on the local console?",
                    isPresented: $confirmEnableConsole,
                    titleVisibility: .visible
                ) {
                    Button("Turn on & open") { state.enableConsoleAndOpen() }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("The console is served by the loopback inspection proxy (127.0.0.1) — it also inspects agent egress for secret leaks, in monitor mode (nothing is blocked). Turning it on restarts the background monitor for a second.")
                }
            }
            HStack(spacing: 12) {
                Spacer()
                Button { SettingsWindowController.shared.show(state: state) } label: {
                    Image(systemName: "gearshape").font(.system(size: 13))
                }
                .buttonStyle(FooterIconButtonStyle())
                .help("Settings (⌘,)")
                .accessibilityLabel("Settings")
                .keyboardShortcut(",", modifiers: .command)
                Button { state.togglePause() } label: {
                    Image(systemName: state.isPaused ? "play.circle" : "pause.circle").font(.system(size: 14))
                }
                .buttonStyle(FooterIconButtonStyle())
                .help(state.isPaused ? "Resume alerts" : "Pause alerts")
                .accessibilityLabel(state.isPaused ? "Resume alerts" : "Pause alerts")
                Button { state.refresh() } label: {
                    Image(systemName: "arrow.clockwise").font(.system(size: 13))
                }
                .buttonStyle(FooterIconButtonStyle())
                .disabled(state.isPaused)
                .help(state.isPaused ? "Paused — resume to refresh" : "Refresh (⌘R)")
                .accessibilityLabel("Refresh")
                .keyboardShortcut("r", modifiers: .command)
                Button { NSApp.terminate(nil) } label: {
                    Image(systemName: "power").font(.system(size: 13))
                }
                .buttonStyle(FooterIconButtonStyle())
                .help("Quit Secure Agent (⌘Q)")
                .accessibilityLabel("Quit Secure Agent")
                .keyboardShortcut("q", modifiers: .command)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
    }

    @State private var confirmEnableConsole = false

    /// "Open console" click: opens when the console is up; when it's off, the
    /// button is the way OUT of the off state (confirmation → one-click
    /// enable), not a dead greyed-out control with a tooltip.
    private func openConsoleTapped() {
        if state.dashboardUnavailableReason == nil {
            state.openDashboard()
        } else if state.connected {
            confirmEnableConsole = true
        }
    }

    private func openAgentTapped() {
        if state.dashboardUnavailableReason == nil {
            state.openDashboard(tab: "agent/chat")
        } else if state.connected {
            // Reuse the console's explicit opt-in rather than silently
            // enabling the inspection proxy behind the user's back.
            confirmEnableAgentConsole = true
        }
    }

    @State private var confirmEnableAgentConsole = false

    private var consoleButtonHelp: String {
        if !state.connected { return "The daemon is not running" }
        if state.dashboardUnavailableReason != nil {
            return "The console is off — click to turn it on"
        }
        return "Open the web console"
    }

    private func sectionHeader(_ title: String, trailing: String) -> some View {
        HStack {
            Text(title.uppercased()).font(.subheadline.weight(.semibold)).foregroundStyle(.secondary).kerning(0.5)
            Spacer()
            Text(trailing).font(.system(.subheadline, design: .monospaced, weight: .semibold)).foregroundStyle(.secondary)
        }
    }

    // MARK: guard prompt language

    /// Plain-language headline: what is this file, and who wants it.
    static func guardPromptHeadline(_ p: GuardPending) -> String {
        AppState.guardPromptHeadline(p)
    }

    static func guardPromptDetail(_ p: GuardPending) -> String {
        p.requestFacts
    }

    /// Advisor recommendation → symbol/color. "allow" reads green, "deny" red,
    /// "look" amber — matching the chip vocabulary the console uses.
    static func advisorSymbol(_ recommendation: String) -> String {
        switch recommendation {
        case "allow": return "checkmark.circle"
        case "deny": return "xmark.octagon"
        default: return "questionmark.circle"
        }
    }

    static func headroomLabel(for host: HostPressureModel) -> String {
        switch host.capacity {
        case "critical": return "Headroom \(host.headroomScore) · Critical"
        case "constrained": return "Headroom \(host.headroomScore) · Constrained"
        default:
            if let available = ByteCount.short(host.availableMemoryBytes) {
                return "\(available) · Headroom \(host.headroomScore)"
            }
            return "Headroom \(host.headroomScore)"
        }
    }

    static func isWorkingRelativeTime(_ seen: String?) -> Bool {
        guard let seen else { return false }
        return seen == "now" || seen.hasSuffix("s")
    }

    static func advisorColor(_ recommendation: String) -> Color {
        switch recommendation {
        case "allow": return .ok
        case "deny": return .bad
        default: return .warn
        }
    }
}

/// A small dot that breathes while a session is working — motion that carries
/// meaning, and respects reduced motion.
private struct HeartbeatDot: View {
    let active: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var pulsing = false

    private var shouldPulse: Bool { active && !reduceMotion }

    var body: some View {
        Circle()
            .fill(active ? Color.ok : Color.secondary.opacity(0.5))
            .frame(width: 6, height: 6)
            .opacity(pulsing ? 1 : 0.75)
            .scaleEffect(pulsing ? 1.0 : 0.85)
            .animation(
                pulsing
                    ? .easeInOut(duration: 1.2).repeatForever(autoreverses: true)
                    : .default,
                value: pulsing
            )
            .onAppear { pulsing = shouldPulse }
            .onChange(of: active) { _, _ in pulsing = shouldPulse }
            .onChange(of: reduceMotion) { _, _ in pulsing = shouldPulse }
            .help(active ? "Working — activity in the last minute" : "Idle")
    }
}

/// Compact relative time for session cards: "now", "14s", "3m", "2h", "5d".
func relativeTime(_ iso: String, now: Date = Date()) -> String? {
    guard let t = EventTime.parse(iso) else { return nil }
    return relativeTime(from: t, now: now)
}

func relativeTime(from t: Date, now: Date = Date()) -> String {
    let d = Int(now.timeIntervalSince(t))
    if d <= 0 { return "now" }
    if d < 60 { return "\(d)s" }
    if d < 3600 { return "\(d / 60)m" }
    if d < 86400 { return "\(d / 3600)h" }
    return "\(d / 86400)d"
}

/// One shared parser serialized via a lock: `ISO8601DateFormatter` is not
/// thread-safe across @MainActor rendering and background tasks.
enum EventTime {
    private static let lock = NSLock()
    nonisolated(unsafe) private static let rfc3339: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()

    /// The daemon also emits plain RFC3339 (no fractional seconds) in some
    /// paths; try both before giving up.
    nonisolated(unsafe) private static let rfc3339NoFrac: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f
    }()

    static func parse(_ iso: String) -> Date? {
        lock.lock()
        defer { lock.unlock() }
        return rfc3339.date(from: iso) ?? rfc3339NoFrac.date(from: iso)
    }
}

/// Memory formatting shared with the agents list.
enum ByteCount {
    static func short(_ bytes: UInt64?) -> String? {
        guard let bytes, bytes > 0 else { return nil }
        return ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .memory)
    }
}

private struct FooterIconButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        FooterIconBody(configuration: configuration)
    }

    private struct FooterIconBody: View {
        let configuration: Configuration
        @Environment(\.isEnabled) private var isEnabled
        @State private var isHovering = false

        var body: some View {
            configuration.label
                .frame(minWidth: 28, minHeight: 26)
                .foregroundStyle(isEnabled ? (isHovering ? .primary : .secondary) : .quaternary)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(Color.primary.opacity(isHovering && isEnabled ? 0.08 : 0))
                )
                .opacity(configuration.isPressed ? 0.7 : 1)
                .contentShape(Rectangle())
                .onHover { isHovering = $0 }
        }
    }
}
