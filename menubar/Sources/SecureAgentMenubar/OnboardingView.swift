import AppKit
import SwiftUI

@MainActor
struct OnboardingView: View {
    @ObservedObject var setup: SetupManager
    @ObservedObject var appState: AppState
    var onOpenConsole: ((ConsoleDestination?) -> Void)?
    var onDone: () -> Void
    var refreshAutomatically = true
    @StateObject private var flow: FirstUseSetupFlow
    @State private var optionsExpanded = false
    @State private var diagnosticsExpanded = false
    @State private var sampleCopyStatus: String?

    init(setup: SetupManager = .shared, appState: AppState, flow: FirstUseSetupFlow? = nil,
         refreshAutomatically: Bool = true, diagnosticsExpanded: Bool = false,
         onOpenConsole: ((ConsoleDestination?) -> Void)? = nil, onDone: @escaping () -> Void) {
        self.setup = setup
        self.appState = appState
        self.onOpenConsole = onOpenConsole
        self.onDone = onDone
        self.refreshAutomatically = refreshAutomatically
        _diagnosticsExpanded = State(initialValue: diagnosticsExpanded)
        _flow = StateObject(wrappedValue: flow ?? FirstUseSetupFlow())
    }

    private var stage: FirstUseSetupStage { flow.stage }
    private var selectedHarness: String { flow.selectedHarness }

    private var state: FirstUseSetupState { setup.firstUseState }
    private var supported: Bool { FirstUseSetupState.supportsHook(selectedHarness) }
    private var installed: Bool { state.installedHarnesses.contains(selectedHarness) }
    private var harnessTitle: String { Self.title(selectedHarness) }
    private var installing: Bool { flow.installing }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    AppBrandMark(size: 44)
                    Text("Set Up Agent").font(.title2.weight(.semibold))
                }
                HStack(spacing: 18) {
                    step("Choose", active: stage == .choose, completed: stage != .choose)
                    step("Enable", active: stage == .enable, completed: stage == .result)
                    step("Result", active: stage == .result)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(24)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch stage {
                    case .choose: choosePath
                    case .enable: enablePath
                    case .result: result
                    }
                    if let error = setup.lastError {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .font(.callout).foregroundStyle(Color.bad)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(24)
            }
            Divider()
            footer.padding(.horizontal, 24).padding(.vertical, 14)
        }
        .frame(minWidth: 520, minHeight: 580)
        .background(Color.windowBackground)
        .tint(Color.brand)
        .task {
            guard refreshAutomatically else { return }
            await setup.refreshState()
            flow.applySuggestedHarness(state.suggestedHarness)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            guard refreshAutomatically else { return }
            Task { await setup.refreshState() }
        }
    }

    private func step(_ title: String, active: Bool, completed: Bool = false) -> some View {
        let icon = completed ? "checkmark.circle.fill" : (active ? "circle.inset.filled" : "circle")
        let stateHint = completed ? ", completed" : (active ? ", current step" : "")
        return Label {
            Text(title)
        } icon: {
            Image(systemName: icon)
                .foregroundStyle(completed ? Color.ok : (active ? Color.brand : .secondary))
        }
        .font(.callout.weight(active ? .semibold : .regular))
        .foregroundStyle(active || completed ? .primary : .secondary)
        .accessibilityLabel("\(title)\(stateHint)")
    }

    private var choosePath: some View {
        VStack(alignment: .leading, spacing: 16) {
            GroupBox("Agent") {
                VStack(alignment: .leading, spacing: 10) {
                    Picker("Agent to set up", selection: Binding(get: { selectedHarness }, set: { flow.selectHarness($0) })) {
                        ForEach(FirstUseSetupState.hookHarnesses, id: \.self) { harness in
                            Text(Self.title(harness)).tag(harness)
                        }
                        ForEach(SetupManager.knownAgents.filter { !FirstUseSetupState.supportsHook($0.name) }, id: \.name) { agent in
                            Text("\(Self.title(agent.name)) · observation").tag(agent.name)
                        }
                    }
                    .accessibilityIdentifier("setup.harness")
                }.frame(maxWidth: .infinity, alignment: .leading).padding(4)
            }
            Text(supported ? "Adds file-access guards. Existing settings are preserved." : "Process monitoring is available; hook setup is not.")
                .font(.callout).foregroundStyle(.secondary)
        }
    }

    private var enablePath: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("\(harnessTitle) hooks").font(.headline)
            Text(FirstUseSetupState.installationDetail(selectedHarness))
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Label(state.installationStatus(for: selectedHarness),
                  systemImage: installed ? "checkmark.circle" : "circle.dotted")
            Text(FirstUseSetupState.supportsProbe(selectedHarness)
                 ? "Connection checks are available under Diagnostics."
                 : FirstUseSetupState.activationGuidance(selectedHarness))
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            monitorStatus
            if !setup.isBundled {
                Text("Use the packaged Secure Agent app to install hooks.")
                    .font(.callout).foregroundStyle(Color.warn)
            }
            Button("View Status") { flow.stage = .result }
                .accessibilityIdentifier("setup.skip-check")
        }
    }

    private var result: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("\(harnessTitle) result").font(.headline)
            if setup.hookSelfTestRunning {
                HStack { ProgressView().controlSize(.small); Text("Checking the installed hook and monitor round trip…") }
            } else {
                let outcome = state.result(for: selectedHarness)
                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        Label(outcome.title, systemImage: outcome.passed ? "checkmark.circle" : "info.circle")
                            .font(.headline)
                        Text(outcome.detail).font(.callout).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        if let receipt = state.receipt(for: selectedHarness) {
                            Text("Last recorded check: \(receipt.checkedAt)").font(.caption).foregroundStyle(.secondary)
                            Text(receipt.hookPath).font(.caption).foregroundStyle(.secondary)
                                .textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(4)
                }
                if let failure = setup.hookSelfTestFailure, setup.hookSelfTestHarness == selectedHarness {
                    Text(failure).font(.callout).foregroundStyle(Color.warn).fixedSize(horizontal: false, vertical: true)
                }
            }
            monitorStatus
            DisclosureGroup("Diagnostics", isExpanded: $diagnosticsExpanded) {
                if FirstUseSetupState.supportsProbe(selectedHarness) && installed {
                    Button("Check Connection") { runCheck() }
                        .disabled(setup.hookSelfTestRunning || !state.daemonAvailable)
                }
                sessionCoverage
            }
            DisclosureGroup("Optional capabilities", isExpanded: $optionsExpanded) {
                OnboardingOptionsView(setup: setup).padding(.top, 12)
            }
            .accessibilityIdentifier("setup.optional")
            Button("More options in Settings…") { SettingsWindowController.shared.show() }
                .buttonStyle(.link)
        }
    }

    private var monitorStatus: some View {
        HStack {
            Label(state.daemonAvailable ? "Monitor answering" : "Monitor status unavailable",
                  systemImage: state.daemonAvailable ? "checkmark.circle" : "exclamationmark.triangle")
                .font(.callout)
            Spacer()
            Button("Recheck Monitor") { Task { await setup.refreshState() } }
                .disabled(setup.hookSelfTestRunning)
        }
    }

    private var sessionCoverage: some View {
        GroupBox("Your first observed session") {
            VStack(alignment: .leading, spacing: 12) {
                Text("In \(harnessTitle), open a project you recognize and try this task. Keep the session open while checking its observations.")
                    .font(.callout).foregroundStyle(.secondary)
                Text(FirstUseSetupState.sampleTask).font(.callout).textSelection(.enabled)
                Button("Copy sample task") {
                    NSPasteboard.general.clearContents()
                    sampleCopyStatus = NSPasteboard.general.setString(FirstUseSetupState.sampleTask, forType: .string)
                        ? "Sample task copied." : "Could not copy. Select the sample text to copy it manually."
                }
                if let sampleCopyStatus { Text(sampleCopyStatus).font(.caption).foregroundStyle(.secondary) }
                Button("Refresh session observations") { Task { await setup.refreshState() } }
                    .disabled(setup.hookSelfTestRunning)
                let sessions = state.sessions.filter { $0.harness == selectedHarness }
                if !state.daemonAvailable || state.sessionsUnavailable {
                    Label("Current session observations are unavailable. Recheck the monitor, then refresh. Retained results do not establish current coverage.", systemImage: "exclamationmark.triangle")
                        .font(.callout).foregroundStyle(Color.warn)
                } else if sessions.isEmpty {
                    Text("No session observed for \(harnessTitle) yet. Run the sample task, then refresh. If it is still missing, check the selected harness in Setup and its supported observation path.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button("Review agent setup") { flow.stage = supported ? .enable : .choose }
                }
                if sessions.count > 1 {
                    Text("Choose the workspace and session that match your task.").font(.callout.weight(.medium))
                }
                ForEach(Array(sessions.prefix(3).enumerated()), id: \.offset) { index, session in
                    VStack(alignment: .leading, spacing: 6) {
                        let workspaceText = session.workspace?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                        if !workspaceText.isEmpty {
                            Text(workspaceText).font(.callout.weight(.medium)).textSelection(.enabled)
                        } else {
                            Text("Workspace not yet reported").font(.callout.weight(.medium)).foregroundStyle(.secondary)
                        }
                        if let id = session.sessionID, !id.isEmpty {
                            Text("Session: \(id)").font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            coveragePath("Guard", session.guardPath)
                            coveragePath("Recorded activity", session.trace)
                            coveragePath("Payload inspection", session.payload)
                        }
                        if state.sessionDestination(for: session, harness: selectedHarness) != nil {
                            Button("Open session evidence") { openSession(session) }
                                .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                                .accessibilityLabel("Open session evidence for \(workspaceText.isEmpty ? "unreported workspace" : workspaceText), session \(session.sessionID ?? "")")
                                .disabled(appState.dashboardUnavailableReason != nil)
                        } else if session.sessionID?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty != false {
                            Text("Session identity is unresolved. Refresh after more activity; a process ID alone cannot select its evidence.")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if sessions.count > 1 { Divider() }
                }
                if state.sessionsTruncated || sessions.count > 3 {
                    Text("This setup list shows only part of the observed sessions. Browse Sessions to find another workspace.").font(.caption).foregroundStyle(.secondary)
                    Button("Browse all sessions") { openConsole(nil) }
                        .keyboardShortcut("0", modifiers: .command)
                        .disabled(appState.dashboardUnavailableReason != nil)
                }
                if let reason = appState.dashboardUnavailableReason {
                    Text("Console unavailable: \(reason). Open Settings to review console and traffic options; no routing is enabled by this step.")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Open Settings…") { SettingsWindowController.shared.show() }
                }
                if let error = appState.lastError {
                    Text(error).font(.callout).foregroundStyle(Color.warn)
                }
                Text("A passed hook check confirms its manual round trip. These session observations cover only recorded activity; they do not establish complete protection.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading).padding(4)
        }
    }

    private func openSession(_ session: SessionCoverageModel) {
        guard let destination = state.sessionDestination(for: session, harness: selectedHarness) else { return }
        openConsole(destination)
    }

    private func openConsole(_ destination: ConsoleDestination?) {
        guard appState.dashboardUnavailableReason == nil else { return }
        if let onOpenConsole { onOpenConsole(destination) }
        else { appState.openDashboard(tab: "sessions", destination: destination) }
    }

    private func coveragePath(_ title: String, _ path: CoveragePathModel) -> some View {
        let presentation = coveragePresentation(title: title, path: path)
        return HStack(spacing: 6) {
            Image(systemName: presentation.symbol)
                .font(.caption)
                .foregroundStyle(presentation.tint)
                .frame(width: 14)
                .accessibilityHidden(true)
            Text(title)
                .font(.caption.weight(.medium))
            Spacer(minLength: 8)
            Text(presentation.status)
                .font(.caption)
                .foregroundStyle(presentation.tint)
        }
        .help(presentation.helpText)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title): \(presentation.status)")
    }

    private func coveragePresentation(title: String, path: CoveragePathModel) -> (symbol: String, tint: Color, status: String, helpText: String) {
        let status: String
        let symbol: String
        let tint: Color
        switch path.state {
        case "observed":
            status = "Observed"
            symbol = "checkmark.circle.fill"
            tint = .ok
        case "not-observed":
            status = "Not yet observed"
            symbol = "circle.dashed"
            tint = .secondary
        case "unsupported":
            status = "Not supported"
            symbol = "minus.circle"
            tint = .secondary
        case "unattributed":
            status = "Not attributed"
            symbol = "exclamationmark.triangle.fill"
            tint = .warn
        case "stale":
            status = "Last-known"
            symbol = "clock.arrow.circlepath"
            tint = .warn
        case "off":
            status = "Off"
            symbol = "pause.circle"
            tint = .secondary
        default:
            status = "Not yet reported"
            symbol = "questionmark.circle"
            tint = .secondary
        }
        var lines = [path.detail]
        if let seen = path.lastSeen { lines.append("Last observed: \(seen)") }
        if path.state == "not-observed" && path.supported {
            lines.append(title == "Payload inspection"
                         ? "Traffic routing is a separate opt-in. Review Traffic in Settings if needed."
                         : "Run the sample task, then refresh. Check this harness's setup if activity is still missing.")
        } else if path.state == "stale" || !["observed", "not-observed", "unsupported", "unattributed", "off"].contains(path.state) {
            lines.append("Refresh observations before relying on this result.")
        }
        return (symbol, tint, status, lines.filter { !$0.isEmpty }.joined(separator: "\n"))
    }

    private func capability(_ title: String, detail: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.callout.weight(.semibold))
            Text(detail).font(.callout).foregroundStyle(.secondary)
        }.fixedSize(horizontal: false, vertical: true)
    }

    @ViewBuilder
    private var footer: some View {
        if stage == .enable {
            VStack(alignment: .trailing, spacing: 10) {
                HStack { secondaryActions; Spacer() }
                primaryAction.fixedSize()
            }
        } else {
            HStack {
                secondaryActions.fixedSize()
                Spacer(minLength: 12)
                primaryAction.fixedSize()
            }
        }
    }

    private var secondaryActions: some View {
        HStack {
            if stage != .choose {
                Button("Change Agent") { flow.stage = .choose }.disabled(setup.hookSelfTestRunning || setup.hookSetupRunning)
            }
            if stage != .result {
                Button("Finish Later", action: onDone).keyboardShortcut(.cancelAction)
                    .disabled(setup.hookSetupRunning)
            }
        }
    }

    private var primaryAction: some View {
        Button(primaryTitle, action: advance)
            .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
            .accessibilityIdentifier("setup.continue")
            .disabled(setup.hookSelfTestRunning || setup.hookSetupRunning || setup.agentSetupRunning != nil || installing ||
                (stage != .result && supported && (!installed || selectedHarness == "openclaw") && !setup.isBundled))
    }

    private var primaryTitle: String {
        switch stage {
        case .choose: return supported && (!installed || selectedHarness == "openclaw") ? "Set Up" : "View Status"
        case .enable:
            if installing { return "Installing…" }
            if selectedHarness == "openclaw" { return "Register OpenClaw Hooks" }
            if installed { return "View Status" }
            return "Set Up"
        case .result: return "Close setup"
        }
    }

    private func advance() {
        switch stage {
        case .choose:
            flow.selectHarness(selectedHarness)
            if !supported || (installed && selectedHarness != "openclaw") { flow.stage = .result }
            else {
                flow.stage = .enable
                Task { await flow.install(using: setup) }
            }
        case .enable:
            if installed && selectedHarness != "openclaw" {
                flow.stage = .result
            }
            else {
                Task { await flow.install(using: setup) }
            }
        case .result: onDone()
        }
    }

    private func runCheck() {
        flow.stage = .result
        Task { await setup.runHookSelfTest(harness: selectedHarness) }
    }

    static func title(_ harness: String) -> String {
        AgentIdentity.displayName(harness)
    }
}
