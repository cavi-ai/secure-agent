import AppKit
import ServiceManagement
import SwiftUI

/// The Settings window: the single place for deliberate configuration —
/// guard policy, firewall enforcement, the local advisor, routing, and app
/// extras. The popover stays a glance surface; this window owns the knobs.
@MainActor
public final class SettingsWindowController: NSObject, NSWindowDelegate {
    public static let shared = SettingsWindowController()

    private var window: NSWindow?

    /// The shared AppState, set once by the AppDelegate at launch so any
    /// surface (menu, wizard, popover) can open Settings without threading
    /// the state through.
    public var appState: AppState?

    public func show() {
        guard let appState else { return }
        show(state: appState)
    }

    /// Opens Settings on one tab.
    func show(tab: SettingsTab) {
        SettingsNavigation.shared.tab = tab
        show()
    }

    public func show(state: AppState, setup: SetupManager = .shared) {
        appState = state
        if let window {
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let view = SettingsView(state: state, setup: setup)
        let hosting = NSHostingController(rootView: view)
        let window = NSWindow(contentViewController: hosting)
        window.title = "Secure Agent Settings"
        window.appearance = NSAppearance(named: .darkAqua)
        window.styleMask = [.titled, .closable, .miniaturizable, .resizable]
        window.setContentSize(NSSize(width: 860, height: 640))
        window.contentMinSize = NSSize(width: 760, height: 520)
        window.center()
        window.isReleasedWhenClosed = false
        window.delegate = self
        self.window = window
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    public func windowWillClose(_ notification: Notification) {
        window = nil
        // A reopened window starts on the first tab, as before tab selection
        // was bindable.
        SettingsNavigation.shared.tab = .fileGuard
    }
}

/// Sidebar groups, in display order.
enum SettingsSection: String, CaseIterable {
    case protection = "Protection"
    case alerts = "Alerts"
    case monitoring = "Monitoring"
    case secureAgent = "Secure Agent"
    case general = "General"

    var tabs: [SettingsTab] { SettingsTab.allCases.filter { $0.section == self } }
}

enum SettingsTab: Hashable, CaseIterable {
    case fileGuard, firewall, notifications, exceptions, providers, telemetry, chat, analysis, traffic, app, updates

    var section: SettingsSection {
        switch self {
        case .fileGuard, .firewall: .protection
        case .notifications, .exceptions: .alerts
        case .providers, .telemetry: .monitoring
        case .chat, .analysis, .traffic: .secureAgent
        case .app, .updates: .general
        }
    }

    var title: String {
        switch self {
        case .fileGuard: "File Guard"
        case .firewall: "Egress Firewall"
        case .notifications: "Notifications"
        case .exceptions: "Exceptions"
        case .providers: "Providers"
        case .telemetry: "Telemetry"
        case .chat: "Chat"
        case .analysis: "Analysis"
        case .traffic: "Traffic"
        case .app: "App"
        case .updates: "Updates"
        }
    }

    var symbol: String {
        switch self {
        case .fileGuard: "lock.shield"
        case .firewall: "network.badge.shield.half.filled"
        case .notifications: "bell.badge"
        case .exceptions: "checklist"
        case .providers: "square.stack.3d.up"
        case .telemetry: "waveform.path.ecg"
        case .chat: "bubble.left.and.text.bubble.right"
        case .analysis: "cpu"
        case .traffic: "arrow.left.arrow.right"
        case .app: "gearshape"
        case .updates: "arrow.triangle.2.circlepath"
        }
    }

    var tint: Color {
        switch self {
        case .fileGuard: .blue
        case .firewall: .indigo
        case .notifications: .red
        case .exceptions: .orange
        case .providers: .teal
        case .telemetry: .green
        case .chat: .brand
        case .analysis: .purple
        case .traffic: .cyan
        case .app, .updates: .gray
        }
    }

    var summary: String {
        switch self {
        case .fileGuard: "What happens when an agent touches a guarded file"
        case .firewall: "Secrets in outbound agent requests: report or block"
        case .notifications: "Which flags send you a notification"
        case .exceptions: "Muted flags and allowed files, each revocable"
        case .providers: "Harness monitoring and hook setup"
        case .telemetry: "File coverage and collector health"
        case .chat: "Chat with a local model on this Mac"
        case .analysis: "The local model that reviews flags"
        case .traffic: "Hook setup and traffic routing for each agent"
        case .app: "Startup, setup, and removal"
        case .updates: "Build version and update channel"
        }
    }
}

/// The Settings window's selected tab, so the menu bar can open it on one.
@MainActor
final class SettingsNavigation: ObservableObject {
    static let shared = SettingsNavigation()
    @Published var tab: SettingsTab = .fileGuard
}

@MainActor
struct SettingsView: View {
    @ObservedObject var state: AppState
    @StateObject private var protection: ProtectionSettings
    @ObservedObject var setup: SetupManager
    @ObservedObject private var nav = SettingsNavigation.shared
    @State var recommendationsExpanded = false
    @State private var trafficHarness = "claude"
    @State var advisorSelectionInitialized = false
    @State var advisorOptionsExpanded = false
    @State private var ruleEdit: ProtectionRuleEdit?
    @State private var removal: ProtectionRuleEdit?
    @State private var confirmRemoval = false
    @State private var policyError: String?
    @State private var guardModeOverrides: [String: String]?
    @State private var sendKindOverrides: [String: String]?
    @State var pathAllows: [GuardPathAllowModel] = []
    @State var mutes: [Mute] = []
    @State var exceptionsError: String?
    @State var advisorMode: SetupManager.AdvisorMode = .managed
    @State var selectedManagedModel = ""
    @State var selectedServerID = ""
    @State var serverAddressDraft = ""
    @State var selectedModel = ""
    @State var chatSelectionInitialized = false
    @State var chatServerAddressDraft = ""
    @State var chatSelectedModel = ""
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(state: AppState, setup: SetupManager = .shared, protection: ProtectionSettings? = nil, advisorOptionsExpanded: Bool = false) {
        self.state = state
        self.setup = setup
        _protection = StateObject(wrappedValue: protection ?? ProtectionSettings())
        _advisorOptionsExpanded = State(initialValue: advisorOptionsExpanded)
    }

    var body: some View {
        HStack(spacing: 0) {
            List(selection: $nav.tab) {
                ForEach(SettingsSection.allCases, id: \.self) { section in
                    Section(section.rawValue) {
                        ForEach(section.tabs, id: \.self) { tab in
                            Label {
                                Text(tab.title)
                            } icon: {
                                SettingsIconTile(symbol: tab.symbol, tint: tab.tint)
                            }
                            .tag(tab)
                        }
                    }
                }
            }
            .listStyle(.sidebar)
            .frame(width: 196)

            Divider()

            VStack(alignment: .leading, spacing: 0) {
                SettingsPageHeader(tab: nav.tab)
                    .padding(.horizontal, 24)
                    .padding(.top, 20)
                    .padding(.bottom, 4)

                selectedPane
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(minWidth: 760, minHeight: 520)
        .background(Color.appSurface)
        .tint(Color.brand)
        .preferredColorScheme(.dark)
        .sheet(item: $ruleEdit) { edit in
            ProtectionRuleEditor(edit: edit, settings: protection) { state.refresh() }
        }
        .confirmationDialog("Remove this protection rule?", isPresented: $confirmRemoval, titleVisibility: .visible) {
            Button("Remove rule", role: .destructive) {
                guard let removal else { return }
                Task {
                    do { try await protection.remove(removal); state.refresh() }
                    catch { policyError = error.localizedDescription }
                }
            }
        } message: {
            Text("\(removal?.ruleID ?? "This rule") will stop protecting its matching \(removal?.kind == .firewall ? "outbound traffic" : "paths").")
        }
        .alert("Rule was not saved", isPresented: Binding(get: { policyError != nil }, set: { if !$0 { policyError = nil } })) {
            Button("OK", role: .cancel) { policyError = nil }
        } message: { Text(policyError ?? "") }
        .task {
            await protection.load()
            await setup.refreshState()
            initializeAdvisorSelection()
            initializeChatSelection()
            loadPathAllows()
            loadMutes()
        }
        .onChange(of: selectedServerID) { _, _ in
            let server = setup.advisorDiscovery.servers.first {
                AdvisorPreferences.normalizedLoopback($0.endpoint) == selectedServerID
            }
            // Hydration and recommendations set both fields together. Keep
            // that model when it belongs to the newly selected server.
            // A typed address that is not a discovered server leaves the
            // model text alone.
            if let server {
                selectedModel = AdvisorModelList.preferred(in: server.models, keeping: selectedModel)
            }
        }
        .onChange(of: setup.advisorDiscovery.servers.count) { _, _ in
            fillEmptyAdvisorSelections()
            fillEmptyChatSelections()
        }
    }

    @ViewBuilder
    private var selectedPane: some View {
        switch nav.tab {
        case .fileGuard: fileGuardPane
        case .firewall: firewallPane
        case .notifications: notificationsPane
        case .exceptions: exceptionsPane
        case .providers: providersTab
        case .telemetry: visibilityTab
        case .chat: chatPane
        case .analysis: analysisPane
        case .traffic: trafficPane
        case .app: generalTab
        case .updates: updatesTab
        }
    }

    // MARK: File Guard — what happens when an agent touches a guarded path

    private var fileGuardPane: some View {
        let current = setup.currentGuardModes()
        let overrides = guardModeOverrides ?? current.modes
        let rules = protection.guardPolicy?.rules ?? []
        let modes = rules.map { overrides[$0.id] ?? $0.mode }
        return Form {
            Section {
                if let error = protection.guardError {
                    Text("Could not load guard rules: \(error)").foregroundStyle(Color.bad)
                    Button("Retry") { Task { await protection.load() } }
                } else if protection.guardPolicy == nil {
                    ProgressView("Loading guard rules…")
                }
                if current.corrupt {
                    Label("guard-modes.json is unreadable. The guard fails closed and denies every guarded path until the file is fixed.",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.callout).foregroundStyle(Color.bad)
                        .fixedSize(horizontal: false, vertical: true)
                } else if protection.guardPolicy != nil {
                    guardStatus(modes)
                }
            }
            Section {
                Button("Add guarded path…", systemImage: "plus") { ruleEdit = ProtectionRuleEdit(kind: .guardPath) }
                    .disabled(protection.guardPolicy == nil || protection.guardError != nil)
            }
            Section {
                ForEach(rules) { rule in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            let catalog = Self.guardRules.first { $0.id == rule.id }
                            guardRow((rule.id, catalog?.label ?? rule.id, catalog?.symbol ?? "folder.badge.gearshape"),
                                     mode: overrides[rule.id] ?? rule.mode)
                            ruleActions(ProtectionRuleEdit(rule: rule))
                        }
                        Text(rule.paths.joined(separator: " · ")).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(2)
                    }
                }
            } header: {
                Text("Guarded paths")
            } footer: {
                Text("Applies when an agent's tool call reads or writes one of these paths. Prompt asks you to Allow Once, Always, or Deny.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("Saved path edits apply to the next hooked tool call. Restart Secure Agent to update background file correlation.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            sendKindsSection(ruleMode: current.corrupt ? "deny" : overrides["untrusted-egress"] ?? "monitor")
            setupError
        }
        .formStyle(.grouped)
        .disabled(protection.saving)
    }

    /// Per-kind modes for sends after untrusted content (guard-categories.json).
    private func sendKindsSection(ruleMode: String) -> some View {
        let current = setup.currentGuardCategoryModes()
        let modes = sendKindOverrides ?? current.modes
        return Section {
            if current.corrupt {
                Label("guard-categories.json is unreadable. The guard fails closed and blocks every send after untrusted content until the file is fixed.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(Color.bad)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(GuardSendKind.tunable, id: \.self) { kind in
                sendKindRow(kind, mode: modes[kind], ruleMode: ruleMode)
            }
        } header: {
            Text("Sends after untrusted content")
        } footer: {
            Text("Applies once a session has read web, MCP, image or downloaded content. A kind set to Follow rule uses the untrusted-egress mode (\(Self.sendKindModeLabel(ruleMode)) now). Ask once per session asks the first time and offers that kind for the rest of the session. A session that matched the injection detector still uses the stricter untrusted-egress-injected mode.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func sendKindRow(_ kind: String, mode: String?, ruleMode: String) -> some View {
        let effective = mode ?? ruleMode
        return Picker(selection: Binding(
            get: { mode ?? "" },
            set: { newMode in
                do {
                    try setup.setGuardCategoryMode(kind: kind, mode: newMode.isEmpty ? nil : newMode)
                    sendKindOverrides = setup.currentGuardCategoryModes().modes
                } catch {
                    setup.report(error)
                }
            }
        )) {
            Text("Follow rule").tag("")
            ForEach(["prompt", "session", "monitor", "deny"], id: \.self) { Text(Self.sendKindModeLabel($0)).tag($0) }
        } label: {
            HStack(spacing: 10) {
                SettingsRowIcon(symbol: "arrow.up.forward.circle",
                                tint: effective == "deny" ? .bad : effective == "monitor" ? .secondary : .warn)
                VStack(alignment: .leading, spacing: 2) {
                    Text(GuardSendKind.label(kind).prefix(1).uppercased() + GuardSendKind.label(kind).dropFirst())
                    Text(Self.sendKindModeEffect(effective)).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .pickerStyle(.menu)
    }

    static func sendKindModeLabel(_ mode: String) -> String {
        switch mode {
        case "prompt": "Ask every time"
        case "session": "Ask once per session"
        case "monitor": "Always allow"
        case "deny": "Block"
        default: mode
        }
    }

    static func sendKindModeEffect(_ mode: String) -> String {
        switch mode {
        case "prompt": "Asks before each send; the prompt can allow the kind for a session, 24 hours, 7 days or always"
        case "session": "Asks once; Allow covers this kind for the rest of the session"
        case "deny": "Blocked outright"
        default: "Logged, never interrupted"
        }
    }

    private func guardStatus(_ modes: [String]) -> some View {
        let deny = modes.filter { $0 == "deny" }.count
        let prompt = modes.filter { $0 == "prompt" }.count
        let monitor = modes.count - deny - prompt
        let stopping = deny + prompt
        let counts = [(deny, "deny"), (prompt, "prompt"), (monitor, "monitor")]
            .filter { $0.0 > 0 }
            .map { "\($0.0) \($0.1)" }
            .joined(separator: " · ")
        return SettingsStatusCard(
            symbol: stopping == 0 ? "eye" : "lock.shield.fill",
            tint: stopping == 0 ? .warn : (stopping == modes.count ? .ok : .brand),
            headline: stopping == 0 ? "Monitoring only" : "Guarding \(stopping) of \(modes.count) path types",
            detail: stopping == 0 ? "Agents that touch guarded files are logged, never stopped." : counts
        )
    }

    private func guardRow(_ rule: (id: String, label: String, symbol: String), mode: String) -> some View {
        Picker(selection: Binding(
            get: { mode },
            set: { newMode in
                do {
                    try setup.setGuardMode(ruleID: rule.id, mode: newMode)
                    guardModeOverrides = setup.currentGuardModes().modes
                } catch {
                    setup.report(error)
                }
            }
        )) {
            Text("Monitor").tag("monitor")
            Text("Prompt").tag("prompt")
            Text("Deny").tag("deny")
        } label: {
            HStack(spacing: 10) {
                SettingsRowIcon(symbol: rule.symbol,
                                tint: mode == "deny" ? .bad : mode == "prompt" ? .warn : .secondary)
                VStack(alignment: .leading, spacing: 2) {
                    Text(rule.label)
                    Text(Self.guardModeEffect(mode))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .pickerStyle(.menu)
    }

    static func guardModeEffect(_ mode: String) -> String {
        switch mode {
        case "deny": "Blocked outright"
        case "prompt": "Asks you before the agent proceeds"
        default: "Logged, never interrupted"
        }
    }

    // MARK: Telemetry — what watches agents

    /// ES collector install + advisor (the observation layer).
    private var visibilityTab: some View {
        Form {
            Section("File telemetry (Endpoint Security)") {
                ESFileTelemetryCard(setup: setup)
            }
            Section("Doctor") {
                TelemetryDoctorSection(setup: setup)
            }
            Section("Transcript & network coverage") {
                HStack {
                    Image(systemName: supervisorCollectorOK ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(supervisorCollectorOK ? Color.ok : Color.warn)
                    Text(supervisorCollectorOK
                         ? "All collectors running"
                         : "A collector is degraded — see the menu bar banner for details")
                        .font(.caption).foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 6) {
                    Text("Review session observations and monitoring issues in the console.")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Open Monitoring") { state.openDashboard(tab: "monitoring") }
                        .disabled(state.dashboardUnavailableReason != nil)
                    if let reason = state.dashboardUnavailableReason {
                        Text(reason).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .formStyle(.grouped)
    }

    @ObservedObject private var supervisorForTab = DaemonSupervisor.shared
    private var supervisorCollectorOK: Bool {
        !(state.status?.collectors ?? []).contains { $0.abandoned }
    }

    // MARK: Notifications — which flags page the operator

    private var notificationsPane: some View {
        let custom = Self.notifyRules.filter { state.notifyOverrides[$0.id] != nil }.count
        return Form {
            Section {
                SettingsStatusCard(
                    symbol: "bell.badge.fill",
                    tint: .red,
                    headline: custom == 0 ? "Critical flags only" : "Critical flags, plus \(custom) custom choice\(custom == 1 ? "" : "s")",
                    detail: "Every other flag waits quietly in the menu bar and the web console."
                )
            }
            Section {
                ForEach(Self.notifyRules, id: \.id) { rule in
                    notifyRow(rule)
                }
            } header: {
                Text("Flag types")
            } footer: {
                Text("A choice here applies to the menu bar and the web console alike.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private func notifyRow(_ rule: (id: String, label: String, symbol: String)) -> some View {
        let choice = notifyBinding(for: rule.id)
        return Picker(selection: choice) {
            Text("Critical only").tag("default")
            Text("Always").tag("always")
            Text("Never").tag("never")
        } label: {
            HStack(spacing: 10) {
                SettingsRowIcon(symbol: rule.symbol)
                VStack(alignment: .leading, spacing: 2) {
                    Text(rule.label)
                    Text(Self.notifyEffect(choice.wrappedValue))
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .pickerStyle(.menu)
    }

    static func notifyEffect(_ choice: String) -> String {
        switch choice {
        case "always": "Notifies on every flag of this type"
        case "never": "Silent; still listed in the menu bar and console"
        default: "Notifies when the flag is critical"
        }
    }

    // MARK: Providers — which harnesses are monitored

    /// Per-provider monitoring toggle, backed by disabled_agents in
    /// config.yaml. Off = the daemon ignores that harness's processes
    /// entirely (no tree rows, no flags, no kill buttons).
    private var providersTab: some View {
        Form {
            HarnessHookSetupSection(setup: setup) { harness in
                Task {
                    do { try await setup.configureHooks(for: harness) }
                    catch { setup.report(error) }
                }
            }
            Section {
                ForEach(SetupManager.knownAgents, id: \.name) { agent in
                    Toggle(isOn: Binding(
                        get: { !setup.disabledAgents.contains(agent.name) },
                        set: { on in setup.setAgentDisabled(agent.name, disabled: !on) }
                    )) {
                        HStack(spacing: 10) {
                            AgentIdentity.tile(agent.name, size: 22)
                            Text(agent.name).font(.system(.body, weight: .medium))
                        }
                    }
                    .toggleStyle(.switch)
                }
            } header: {
                Text("Monitored harnesses")
            } footer: {
                Text("Turn a harness off to stop monitoring its processes. Takes effect on the daemon's next config reload.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    private var generalTab: some View {
        Form {
            Section("Background") {
                Toggle("Open at Login", isOn: Binding(
                    get: { setup.isLoginItemEnabled },
                    set: { on in run { if on { try setup.enableLoginItem() } else { try setup.disableLoginItem() } } }
                ))
                cliRow
            }
            Section {
                HStack {
                    Button("Setup & Permissions…") { OnboardingWindowController.shared.show() }
                    Spacer()
                    Button("Uninstall…", role: .destructive) { confirmUninstall() }
                }
            }
            if let err = setup.lastError {
                Text(err).foregroundStyle(.red).font(.caption)
            }
        }
        .formStyle(.grouped)
    }

    private var cliRow: some View {
        let status = setup.cliLinkState()
        let installing = setup.cliInstalling
        return HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Command-line tool").fontWeight(.medium)
                if installing {
                    Label("Installing…", systemImage: "arrow.triangle.2.circlepath")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Color.brand)
                        .symbolEffect(.pulse, options: .repeating, isActive: !reduceMotion)
                } else if let failure = setup.cliFailure {
                    Text("Install failed")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(Color.bad)
                    Text(failure)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                } else {
                    Label(status.headline, systemImage: status.symbol)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(cliTint(status))
                    Text(status.detail)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 8)
            Button(installing ? "Installing…" : (status == .installed ? "Reinstall" : "Install")) {
                Task { await setup.installCLI() }
            }
            .disabled(installing || status == .unavailable)
            .accessibilityIdentifier("settings.cli.install")
        }
        .accessibilityElement(children: .contain)
    }

    private func cliTint(_ status: CLILinkState) -> Color {
        switch status {
        case .installed: return .ok
        case .missing: return .secondary
        case .unavailable, .otherFile, .otherLink: return .warn
        }
    }

    // MARK: Secure Agent — local chat, analysis model, traffic routing

    private var chatPane: some View {
        Form {
            chatSection
            automaticReviewSection
            setupError
        }
        .formStyle(.grouped)
    }

    private var trafficPane: some View {
        Form {
            HarnessTrafficSetupSection(setup: setup, harness: $trafficHarness) { harness in
                Task {
                    do { try await setup.configureHooks(for: harness) }
                    catch { setup.report(error) }
                }
            }
            setupError
        }
        .formStyle(.grouped)
    }

    @ViewBuilder
    var setupError: some View {
        if let err = setup.lastError {
            Text(err).foregroundStyle(.red).font(.caption)
        }
    }

    private func initializeChatSelection() {
        guard !chatSelectionInitialized else {
            fillEmptyChatSelections()
            return
        }
        chatSelectionInitialized = true
        let persistedEndpoint = AdvisorPreferences.normalizedLoopback(setup.systemAgentEndpoint) ?? "http://127.0.0.1:11434"
        chatServerAddressDraft = AdvisorPreferences.displayAddress(persistedEndpoint)
        chatSelectedModel = setup.systemAgentModel
        fillEmptyChatSelections()
    }

    private func fillEmptyChatSelections() {
        let discovery = setup.advisorDiscovery
        if chatServerAddressDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let first = discovery.servers.first {
            chatServerAddressDraft = AdvisorPreferences.displayAddress(first.endpoint)
        }
        let endpoint = AdvisorPreferences.normalizedLoopback(chatServerAddressDraft)
        let selectedServer = endpoint.flatMap { ep in
            discovery.servers.first { AdvisorPreferences.normalizedLoopback($0.endpoint) == ep }
        }
        if chatSelectedModel.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, let server = selectedServer, !server.models.isEmpty {
            chatSelectedModel = AdvisorModelList.preferred(in: server.models, keeping: "")
        }
    }

    private var chatSection: some View {
        let discovery = setup.advisorDiscovery
        let endpoint = AdvisorPreferences.normalizedLoopback(chatServerAddressDraft)
        let selectedServer = endpoint.flatMap { ep in
            discovery.servers.first { AdvisorPreferences.normalizedLoopback($0.endpoint) == ep }
        }
        let cleanModel = chatSelectedModel.trimmingCharacters(in: .whitespacesAndNewlines)
        let persistedEndpoint = AdvisorPreferences.normalizedLoopback(setup.systemAgentEndpoint)
        let hasUnappliedChanges = endpoint != nil && (endpoint != persistedEndpoint || cleanModel != setup.systemAgentModel)

        return Section("Chat") {
            Toggle("Enable chat", isOn: Binding(
                get: { setup.systemAgentEnabled },
                set: { setup.setSystemAgentEnabled($0) }
            ))
            Text("Chat with a local mlx-agent (mlx-lm), Ollama, LM Studio, llama.cpp, or custom OpenAI-compatible server on this Mac. Shell commands require your confirmation before they run.")
                .font(.caption).foregroundStyle(.secondary)
            if !discovery.servers.isEmpty {
                ForEach(discovery.servers) { srv in
                    serverChoiceCard(
                        srv,
                        selected: AdvisorPreferences.normalizedLoopback(srv.endpoint) == endpoint,
                        idPrefix: "settings.chat"
                    ) {
                        chatServerAddressDraft = AdvisorPreferences.displayAddress(srv.endpoint)
                        chatSelectedModel = AdvisorModelList.preferred(in: srv.models, keeping: chatSelectedModel)
                    }
                }
            }
            TextField("Address", text: $chatServerAddressDraft, prompt: Text("127.0.0.1:11434"))
                .accessibilityIdentifier("settings.chat.address")
            if !chatServerAddressDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, endpoint == nil {
                Text("Use a loopback address on this Mac, such as 127.0.0.1:11434.")
                    .font(.caption).foregroundStyle(Color.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let server = selectedServer, !server.models.isEmpty {
                let groups = AdvisorModelList.ordered(server.models)
                Picker("Model", selection: $chatSelectedModel) {
                    if !chatSelectedModel.isEmpty && !server.models.contains(chatSelectedModel) {
                        Text("\(chatSelectedModel) (not on server)").tag(chatSelectedModel)
                        Divider()
                    }
                    ForEach(groups.chat, id: \.self) { Text($0).tag($0) }
                    if !groups.chat.isEmpty && !groups.other.isEmpty { Divider() }
                    ForEach(groups.other, id: \.self) { Text($0).tag($0) }
                }
                .pickerStyle(.menu)
                .accessibilityIdentifier("settings.chat.model")
            } else {
                TextField("Model (optional)", text: $chatSelectedModel, prompt: Text("Auto-select compact local model"))
                    .accessibilityIdentifier("settings.chat.modelField")
            }
            HStack(spacing: 10) {
                Button("Apply server & model") {
                    if let endpoint {
                        setup.setSystemAgentConfig(endpoint: endpoint, model: cleanModel)
                    }
                }
                .disabled(endpoint == nil || !hasUnappliedChanges)
                Button("Recheck servers") { Task { await setup.refreshState() } }
            }
            Button("Open Secure Agent chat") { state.openDashboard(tab: "agent") }
                .disabled(state.dashboardUnavailableReason != nil)
            DisclosureGroup("Tools and diagnostics") {
                Text("The agent can read built-in procedures and a bounded snapshot of recorded findings and related session activity. It cannot read arbitrary files or execute a tool command.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("System agent debug logging", isOn: Binding(
                    get: { setup.systemAgentDebug },
                    set: { setup.setSystemAgentDebug($0) }
                ))
                Text("Logs include tool names, sizes and timings. Prompts, evidence, arguments and replies are excluded.")
                    .font(.caption).foregroundStyle(.secondary)
                Button("Open daemon log") { setup.openSystemAgentLog() }
            }
        }
    }

    private var automaticReviewSection: some View {
        Section("Automatic finding review") {
            Toggle("Review new findings automatically", isOn: Binding(
                get: { setup.systemAgentAutoReview },
                set: { setup.setSystemAgentAutoReview($0) }
            ))
            .disabled(!setup.systemAgentEnabled)
            Text("Your configured local model reviews a masked evidence summary and saves a recommendation. Review does not run commands, dismiss findings or change protection. Commands and harness dispatches require your separate confirmation.")
                .font(.caption).foregroundStyle(.secondary)

            Text("A new finding is a newly recorded security observation, such as a secret in agent traffic or a transcript, Keychain access, or a suspected prompt injection. Repeats grouped into an existing finding do not trigger another review. Turning this on does not review older findings.")
                .font(.caption).foregroundStyle(.secondary)

            Picker("Minimum detector severity", selection: Binding(
                get: { setup.autoReviewPolicy.minimumSeverity },
                set: { setup.setAutoReviewMinimumSeverity($0) }
            )) {
                Text("Informational and above (1+)").tag(1)
                Text("Warning and above (2+, default)").tag(2)
                Text("Critical only (3)").tag(3)
            }
            .disabled(!setup.autoReviewPolicyAvailable)

            DisclosureGroup("Finding types (\(Self.autoReviewRules.filter { !setup.autoReviewPolicy.excludedRules.contains($0.id) }.count) of \(Self.autoReviewRules.count) included)") {
                ForEach(Self.autoReviewRules, id: \.id) { rule in
                    Toggle(rule.label, isOn: Binding(
                        get: { !setup.autoReviewPolicy.excludedRules.contains(rule.id) },
                        set: { setup.setAutoReviewRule(rule.id, included: $0) }
                    ))
                }
            }
            .disabled(!setup.autoReviewPolicyAvailable)

            Text("Only unacknowledged findings that meet both choices qualify. Changes are saved automatically and apply to future findings and batches still waiting. Previously skipped findings can be sent for review manually.")
                .font(.caption).foregroundStyle(.secondary)
            Text("To change what is detected, use File Guard or Egress Firewall under Protection. These choices control automatic review; notification choices are separate.")
                .font(.caption).foregroundStyle(.secondary)

            DisclosureGroup("Review timing and test-value evidence") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("A batch waits 2 minutes after its first finding. Reviews are at least 10 minutes apart, with up to 10 findings each. A busy agent retries later. Acknowledged or newly excluded findings are skipped before sending.")
                    Text("The model considers sample keys, placeholders and test-value evidence; test context alone does not prove a value is safe.")
                }
                .font(.caption).foregroundStyle(.secondary)
            }

            Button("Open Agent review queue") { state.openDashboard(tab: "agent") }
                .disabled(state.dashboardUnavailableReason != nil)
        }
    }

    private func confirmUninstall() {
        // Shared confirmation lives in SetupManager; terminate mirrors the
        // right-click menu path (uninstalling without quitting leaves a
        // half-removed monitor running).
        if setup.confirmUninstall() {
            NSApp.terminate(nil)
        }
    }

    private func runAsync(_ action: @escaping () throws -> Void) async {
        do { try action() } catch { setup.report(error) }
        await setup.refreshState()
    }

    private func run(_ action: () throws -> Void) {
        do { try action() } catch { setup.report(error) }
        Task { await setup.refreshState() }
    }

    // MARK: Guard

    static let guardRules: [(id: String, label: String, symbol: String)] = [
        ("ssh-keys", "SSH private keys", "key"),
        ("cloud-creds", "Cloud credentials", "cloud"),
        ("keychain", "Keychain", "lock"),
        ("env-files", ".env files", "doc.text"),
        ("shell-rc", "Shell config", "terminal"),
        ("harness-config", "Harness config & hooks", "gearshape.2"),
    ]

    // MARK: Notifications

    static let notifyRules: [(id: String, label: String, symbol: String)] = [
        ("proxy-secret-leak", "Secret leaving in agent traffic", "network"),
        ("sensitive-read-then-connect", "Secret read, then connected out", "arrow.triangle.branch"),
        ("keychain-access", "Keychain file access", "lock"),
        ("keychain-security-cli", "Keychain CLI (security tool)", "terminal"),
        ("tcc-tamper", "Privacy permissions (TCC) tamper", "hand.raised"),
        ("proxy-prompt-injection", "Prompt injection in a response", "exclamationmark.bubble"),
        ("secret-in-transcript", "Secret appeared in an agent transcript", "doc.text.magnifyingglass"),
    ]

    // Review also covers inspection failures and the generic proxy finding;
    // these do not have notification overrides in the existing alert pane.
    private static let autoReviewRules: [(id: String, label: String, symbol: String)] = notifyRules + [
        ("proxy-inspection-incomplete", "Agent request could not be fully inspected", "exclamationmark.shield"),
        ("proxy-payload-inspection", "Other agent traffic inspection finding", "network"),
    ]

    /// Three-state picker backed by the daemon's override store: "default" is
    /// the ABSENCE of an override (nil), not a third value.
    private func notifyBinding(for rule: String) -> Binding<String> {
        Binding(
            get: {
                guard let v = state.notifyOverrides[rule] else { return "default" }
                return v ? "always" : "never"
            },
            set: { newVal in
                let override: Bool? = newVal == "default" ? nil : (newVal == "always")
                Task { await state.setNotifyOverride(rule: rule, notify: override) }
            }
        )
    }

    // MARK: Egress Firewall

    private var firewallPane: some View {
        let rules: [AppState.FirewallRuleRow]
        if let patterns = protection.patterns {
            let configured = Set(patterns.map(\.id))
            rules = patterns.map { pattern in
                AppState.FirewallRuleRow(id: pattern.id, stat: state.firewallRules.first { $0.id == pattern.id }?.stat
                    ?? RuleStatModel(wouldBlock: 0, blocked: 0, legit: 0, mode: pattern.mode, type: pattern.type))
            } + state.firewallRules.filter { !configured.contains($0.id) && !protection.removedPatternIDs.contains($0.id) }
        } else {
            rules = state.firewallRules
        }
        return Form {
            Section {
                if let error = protection.firewallError {
                    Text("Could not load editable firewall rules: \(error)").foregroundStyle(Color.bad)
                    Button("Retry") { Task { await protection.load() } }
                }
                Button("Add firewall rule…", systemImage: "plus") { ruleEdit = ProtectionRuleEdit(kind: .firewall) }
                    .disabled(protection.patterns == nil || protection.firewallError != nil)
            }
            if rules.isEmpty {
                Section {
                    SettingsEmptyRow(symbol: "network.slash", title: "No firewall rules reported",
                                     detail: "Rules appear here once the daemon is running with the firewall on.")
                }
            } else {
                Section {
                    firewallStatus(rules)
                } footer: {
                    Text("On stops the request. Off reports the match and lets the request go out. Turn a rule on once its matches are real leaks.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                ForEach(FirewallRuleCatalog.groups(rules)) { group in
                    Section {
                        ForEach(group.rules) { rule in
                            HStack {
                                firewallRow(rule)
                                if let pattern = protection.patterns?.first(where: { $0.id == rule.id }) {
                                    ruleActions(ProtectionRuleEdit(pattern: pattern))
                                }
                            }
                        }
                    } header: {
                        firewallGroupHeader(group)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .disabled(protection.saving)
    }

    private func ruleActions(_ edit: ProtectionRuleEdit) -> some View {
        HStack(spacing: 8) {
            Button("Edit") { ruleEdit = edit }
                .accessibilityLabel("Edit \(edit.ruleID)")
            Button(role: .destructive) { removal = edit; confirmRemoval = true } label: {
                Image(systemName: "trash")
            }
            .accessibilityLabel("Remove \(edit.ruleID)")
        }
        .buttonStyle(.borderless)
    }

    private func firewallStatus(_ rules: [AppState.FirewallRuleRow]) -> some View {
        let total = rules.count
        let blocking = rules.filter { $0.stat.mode == "block" }.count
        let blocked = state.firewallBlocked
        let wouldBlock = state.firewallWouldBlock
        var counts: [String] = []
        if blocked > 0 { counts.append("\(blocked) request\(blocked == 1 ? "" : "s") blocked") }
        if wouldBlock > 0 { counts.append("\(wouldBlock) would have been blocked") }
        let tally = counts.isEmpty ? "No secrets matched in agent traffic yet." : counts.joined(separator: " · ")
        return SettingsStatusCard(
            symbol: blocking == 0 ? "eye" : (blocking == total ? "checkmark.shield.fill" : "shield.lefthalf.filled"),
            tint: blocking == 0 ? .warn : (blocking == total ? .ok : .brand),
            headline: blocking == 0 ? "Monitoring only"
                : blocking == total ? "All \(total) rules block"
                : "\(blocking) of \(total) rules block",
            detail: blocking == 0 ? "Matches are reported and the request still goes out. \(tally)" : tally
        )
    }

    private func firewallGroupHeader(_ group: FirewallRuleCatalog.Group) -> some View {
        HStack {
            Text(group.title)
            Spacer()
            if let action = FirewallRuleCatalog.bulkAction(for: group) {
                Button(action.title) {
                    Task { await state.setFirewallMode(rules: action.rules, mode: action.mode) }
                }
                .buttonStyle(.link)
                .font(.callout)
                .accessibilityLabel("\(action.title) \(group.title)")
            }
        }
    }

    private func firewallRow(_ rule: AppState.FirewallRuleRow) -> some View {
        let title = FirewallRuleCatalog.title(for: rule.id)
        let named = title != rule.id
        let blocking = rule.stat.mode == "block"
        return Toggle(isOn: Binding(
            get: { blocking },
            set: { on in state.setFirewallMode(rule: rule.id, mode: on ? "block" : "monitor") }
        )) {
            HStack(spacing: 10) {
                SettingsRowIcon(symbol: blocking ? "shield.fill" : "eye", tint: blocking ? .ok : .secondary)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(named ? .body : .body.monospaced())
                    HStack(spacing: 6) {
                        if named {
                            Text(rule.id).font(.caption.monospaced()).foregroundStyle(.secondary)
                        }
                        if rule.stat.blocked > 0 {
                            CountBadge(text: "\(rule.stat.blocked) blocked", tint: .bad)
                        }
                        if rule.stat.wouldBlock > 0 {
                            CountBadge(text: "\(rule.stat.wouldBlock) would block", tint: .warn)
                        }
                        if rule.stat.legit > 0 {
                            CountBadge(text: "\(rule.stat.legit) legit", tint: .secondary)
                        }
                    }
                }
            }
        }
        .toggleStyle(.switch)
    }

    // MARK: Updates

    @ObservedObject private var updates = UpdateManager.shared

    private var updatesTab: some View {
        Form {
            Section("This build") {
                HStack {
                    Text("Version")
                    Spacer()
                    Text(state.status?.version ?? "dev").font(.system(.body, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                Picker("Channel", selection: $updates.channel) {
                    ForEach(UpdateManager.Channel.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                if updates.channel == .nightly {
                    Text("Nightly builds from origin/main of a local git checkout (packaging/update_nightly.sh). Stable installs from the verified release DMG.")
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Section {
                HStack {
                    Button("Check now") {
                        Task { await updates.checkNow(currentVersion: state.status?.version ?? "dev") }
                    }
                    .disabled(updates.state == .checking || updates.state == .downloading || updates.state == .installing || updates.state == .nightlyRunning)
                    if let v = updates.availableVersion {
                        Button("Install \(v)") {
                            Task { await updates.applyUpdate(currentVersion: state.status?.version ?? "dev") }
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }
                statusLine(updates.state)
            }
        }
        .formStyle(.grouped)
    }

    @ViewBuilder
    private func statusLine(_ s: UpdateManager.State) -> some View {
        switch s {
        case .idle:
            EmptyView()
        case .checking:
            Label("Checking…", systemImage: "arrow.triangle.2.circlepath").font(.caption).foregroundStyle(.secondary)
        case .upToDate(let msg):
            Label(msg, systemImage: "checkmark.circle").font(.caption).foregroundStyle(.green)
        case .available(let v):
            Label("Update available: \(v)", systemImage: "arrow.down.circle").font(.caption).foregroundStyle(.orange)
        case .downloading:
            Label("Downloading & verifying…", systemImage: "arrow.down.doc").font(.caption).foregroundStyle(.secondary)
        case .installing:
            Label("Installing…", systemImage: "shippingbox").font(.caption).foregroundStyle(.secondary)
        case .nightlyRunning:
            Label("Building from origin/main…", systemImage: "hammer").font(.caption).foregroundStyle(.secondary)
        case .error(let msg):
            Label(msg, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.red)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}


/// The guided file-telemetry card, one state per step of the in-bundle
/// collector daemon's lifecycle (see `esCardState`):
///   A. not registered     → "Enable file telemetry" (registers the daemon)
///   B. requires approval  → "Allow in Login Items"
///   C. enabled, no grant  → "Open Permissions" + "turn on Secure Agent",
///                           polling live
///   D. collector replaced → C plus the re-grant sentence: the grant belongs
///                           to the previous build until the spool advances
///   E. plist not in the bundle → "Rebuild the app"
///   active                → green, done. Remove stays available.
/// A collector installed by an earlier version outside the bundle shares
/// the launchd label, so "Remove old helper" comes before everything else.
/// SetupManager's autopilot takes A–D on its own and polls while C/D wait;
/// every stage but active offers "Run Doctor".
@MainActor
struct ESFileTelemetryCard: View {
    @ObservedObject var setup: SetupManager

    private var stage: ESStage { setup.esStage }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                stageBadge
                VStack(alignment: .leading, spacing: 2) {
                    Text(stage.title).font(.system(.body, weight: .medium))
                    Text(stage.detail)
                        .font(.caption).foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                controls
                if stage != .active {
                    Button("Run Doctor") { Task { await setup.runDoctor() } }
                        .controlSize(.small)
                        .disabled(setup.doctorActivity != .idle)
                }
            }
            if stage == .needsGrant || stage == .needsRegrant {
                Label(ESStage.grantInstruction, systemImage: "cursorarrow.click.2")
                    .font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var stageBadge: some View {
        Image(systemName: stage.icon)
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(stage.tint)
            .frame(width: 30, height: 30)
            .background(stage.tint.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 7))
    }

    @ViewBuilder
    private var controls: some View {
        switch stage {
        case .legacyInstalled:
            Button("Remove old helper") {
                Task {
                    await setup.removeLegacyESHelper()
                    await setup.refreshState()
                }
            }
            .buttonStyle(.borderedProminent).tint(.brand).controlSize(.small)
        case .notRegistered:
            Button("Enable file telemetry") {
                Task {
                    do { try await setup.installESCollectorAsync() }
                    catch { setup.report(error) }
                }
            }
            .buttonStyle(.borderedProminent).tint(.brand).controlSize(.small)
        case .requiresApproval:
            Button("Allow in Login Items") { setup.openESLoginItems() }
                .buttonStyle(.borderedProminent).tint(.brand).controlSize(.small)
        case .needsGrant, .needsRegrant:
            Button("Open Permissions") { setup.openESPermissions() }
                .buttonStyle(.borderedProminent).tint(.brand).controlSize(.small)
        case .wrongLocation, .notFound:
            EmptyView()
        case .active:
            Button("Remove", role: .destructive) {
                do { try setup.removeESCollector() }
                catch { setup.report(error) }
            }
            .controlSize(.small)
        }
    }
}

/// The Telemetry Doctor: one row per check with its state, cause and fix,
/// plus "Fix all" (fixes in check order, waiting on System Settings switches).
/// A run names the current phase on the header and on the row it is touching.
@MainActor
struct TelemetryDoctorSection: View {
    @ObservedObject var setup: SetupManager
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var busy: Bool { setup.doctorActivity != .idle }
    private var hasFixes: Bool { DoctorFix.canFixAll(setup.doctorChecks) }
    private var rows: [DoctorCheck] { TelemetryDoctor.displayRows(setup.doctorChecks) }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .firstTextBaseline) {
                phaseHeader
                Spacer(minLength: 8)
                Button("Run Doctor") { Task { await setup.runDoctor() } }
                    .controlSize(.small).disabled(busy)
                Button("Fix all") { Task { await setup.fixAllDoctorChecks() } }
                    .buttonStyle(.borderedProminent).tint(.brand).controlSize(.small)
                    .disabled(busy || !hasFixes)
            }
            ForEach(rows) { check in
                doctorRow(check)
            }
        }
        .task { if setup.doctorChecks.isEmpty { await setup.runDoctor() } }
    }

    @ViewBuilder
    private var phaseHeader: some View {
        if let line = setup.doctorActivity.headline(checkTitle: checkTitle) {
            HStack(spacing: 6) {
                Image(systemName: headerSymbol)
                    .symbolEffect(.pulse, options: .repeating, isActive: !reduceMotion)
                Text(line)
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(headerTint)
            .accessibilityAddTraits(.updatesFrequently)
        } else {
            Text(summary)
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var headerSymbol: String {
        if case .waiting = setup.doctorActivity { return "hourglass" }
        return "arrow.triangle.2.circlepath"
    }

    private var headerTint: Color {
        if case .waiting = setup.doctorActivity { return .warn }
        return .brand
    }

    private func doctorRow(_ check: DoctorCheck) -> some View {
        let hasResult = setup.doctorChecks.contains { $0.id == check.id }
        let phase = setup.doctorActivity.phase(for: check.id, hasResult: hasResult)
        return HStack(alignment: .top, spacing: 8) {
            rowIcon(phase, check)
                .frame(width: 16)
            VStack(alignment: .leading, spacing: 2) {
                Text(check.title).font(.system(.body, weight: .medium))
                Text(setup.doctorActivity.rowDetail(for: check.id, cause: check.cause, hasResult: hasResult))
                    .font(.caption)
                    .foregroundStyle(phase == .settled ? Color.secondary : phaseTint(phase))
                    .fixedSize(horizontal: false, vertical: true)
                    .contentTransition(.opacity)
            }
            Spacer(minLength: 8)
            if phase == .settled, let fix = check.fix, check.state != .pass {
                Button(fix.title) { Task { await setup.fixDoctorCheck(check, waitForUser: false) } }
                    .controlSize(.small).disabled(busy)
            }
        }
        .padding(.vertical, 4)
        .padding(.horizontal, 6)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(phaseFill(phase))
        )
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.25), value: phase)
    }

    @ViewBuilder
    private func rowIcon(_ phase: DoctorRowPhase, _ check: DoctorCheck) -> some View {
        switch phase {
        case .pending:
            Image(systemName: "circle")
                .foregroundStyle(.tertiary)
        case .checked:
            Image(systemName: "smallcircle.filled.circle")
                .foregroundStyle(.secondary)
        case .checking, .fixing:
            Image(systemName: "arrow.triangle.2.circlepath")
                .foregroundStyle(Color.brand)
                .symbolEffect(.pulse, options: .repeating, isActive: !reduceMotion)
        case .waiting:
            Image(systemName: "hourglass")
                .foregroundStyle(Color.warn)
                .symbolEffect(.pulse, options: .repeating, isActive: !reduceMotion)
        case .settled:
            Image(systemName: check.state.icon)
                .foregroundStyle(stateTint(check.state))
        }
    }

    private func phaseFill(_ phase: DoctorRowPhase) -> Color {
        switch phase {
        case .pending, .checked, .settled: return .clear
        case .checking, .fixing: return Color.brand.opacity(0.1)
        case .waiting: return Color.warn.opacity(0.12)
        }
    }

    private func phaseTint(_ phase: DoctorRowPhase) -> Color {
        switch phase {
        case .pending, .checked, .settled: return .secondary
        case .checking, .fixing: return .brand
        case .waiting: return .warn
        }
    }

    private func checkTitle(_ id: String) -> String? {
        rows.first { $0.id == id }?.title
    }

    private var summary: String {
        if setup.doctorChecks.isEmpty { return "Not run yet" }
        let fail = setup.doctorChecks.filter { $0.state == .fail }.count
        let warn = setup.doctorChecks.filter { $0.state == .warn }.count
        return "\(fail) failing, \(warn) warning, \(setup.doctorChecks.count - fail - warn) passing"
    }

    private func stateTint(_ state: DoctorState) -> Color {
        switch state {
        case .pass: return .ok
        case .warn: return .warn
        case .fail: return .bad
        }
    }
}

/// Maps the collector daemon's registration status and the spool facts to
/// the card state. Registration comes first: until the daemon is enabled
/// nothing can hold a grant. macOS answers `.notFound` for a service it has
/// never seen, so with the plist in the bundle that means "not registered
/// yet"; only a missing plist means the build lacks the service.
func esCardState(status: SMAppService.Status, plistPresent: Bool, tccGranted: Bool, helperReplaced: Bool) -> ESStage {
    switch status {
    case .notFound:
        return plistPresent ? .notRegistered : .notFound
    case .requiresApproval:
        return .requiresApproval
    case .enabled:
        // An old spool still has bytes, so a replaced collector would read
        // as active; the re-grant outranks it until the spool advances.
        if helperReplaced { return .needsRegrant }
        return tccGranted ? .active : .needsGrant
    case .notRegistered:
        return .notRegistered
    @unknown default:
        return .notRegistered
    }
}

enum ESStage: CaseIterable {
    case wrongLocation, legacyInstalled, notRegistered, requiresApproval, needsGrant, needsRegrant, notFound, active

    /// The Full Disk Access step, shown under C and D.
    static let grantInstruction = FileTelemetryPermissionGuidance.instruction

    /// States that wait on a switch in System Settings.
    var awaitsUser: Bool {
        self == .requiresApproval || self == .needsGrant || self == .needsRegrant
    }

    var title: String {
        switch self {
        case .wrongLocation: return "Run Secure Agent from Applications"
        case .legacyInstalled: return "Remove the old file-telemetry helper"
        case .notRegistered: return "File telemetry is off"
        case .requiresApproval: return "Allow Secure Agent in Login Items"
        case .needsGrant: return "One switch left: allow Secure Agent"
        case .needsRegrant: return "Re-grant Full Disk Access: Secure Agent changed"
        case .notFound: return "Rebuild the app"
        case .active: return "File telemetry active"
        }
    }

    var detail: String {
        switch self {
        case .wrongLocation:
            return "\(AppIdentity.wrongLocationMessage). Quit this copy and open \(AppIdentity.installedAppPath)."
        case .legacyInstalled:
            return "An earlier version installed file telemetry outside the app. Remove it (one admin prompt), then enable file telemetry here."
        case .notRegistered:
            return "File telemetry runs eslogger from a background service inside Secure Agent. No admin password: macOS asks you to allow Secure Agent in Login Items."
        case .requiresApproval:
            return "The file-telemetry service is listed under Secure Agent in Login Items. Turn it on there; this card updates automatically."
        case .needsGrant:
            return "The service is running and retrying every 60s. It's waiting on Full Disk Access for Secure Agent."
        case .needsRegrant:
            return "A new build of Secure Agent was installed and macOS tied the permission to the previous one. Turn Secure Agent off and on again in Full Disk Access."
        case .notFound:
            return "This build of Secure Agent does not contain the file-telemetry service. Rebuild the app, then open the new copy."
        case .active:
            return "The file-telemetry service is running and the daemon is reading its stream."
        }
    }

    var icon: String {
        switch self {
        case .wrongLocation: return "folder"
        case .legacyInstalled: return "trash"
        case .notRegistered: return "waveform.path.ecg"
        case .requiresApproval: return "switch.2"
        case .needsGrant: return "lock.open"
        case .needsRegrant: return "lock.rotation"
        case .notFound: return "hammer"
        case .active: return "checkmark.seal.fill"
        }
    }

    var tint: Color {
        switch self {
        case .wrongLocation, .legacyInstalled, .notFound: return .warn
        case .notRegistered: return .secondary
        case .requiresApproval, .needsGrant, .needsRegrant: return .orange
        case .active: return .ok
        }
    }
}
