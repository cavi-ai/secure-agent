import AppKit
import Darwin
import Foundation
import ServiceManagement

/// Owns first-run setup and teardown: harness hooks, login item, CLI symlink,
/// and Full Disk Access guidance. The daemon itself is not set up here — it is
/// a child process of the app (see `DaemonSupervisor`), not a LaunchAgent, so
/// it can never outlive the visible menu bar app.
@MainActor
public final class SetupManager: ObservableObject {
    public static let shared = SetupManager(deferAutomaticTelemetry:
        !AppPreferences.shared.bool(forKey: "setupWizardDismissed") ||
        AppPreferences.shared.bool(forKey: firstUseTelemetryConsentKey))
    static let firstUseTelemetryConsentKey = "firstUseTelemetryRequiresConsent"

    public static let daemonLabel = "com.cavi-ai.secure-agentd"
    /// The privileged Endpoint Security collector: a LaunchDaemon shipped in
    /// the bundle (Contents/Library/LaunchDaemons) and registered with
    /// SMAppService.daemon, so macOS attributes it to Secure Agent.
    public nonisolated static let esCollectorLabel = "com.cavi-ai.secure-agent-esd"
    public nonisolated static let esCollectorPlistName = "\(esCollectorLabel).plist"
    /// The collector executable the plist's BundleProgram names.
    public static let esCollectorExecutable = "Contents/MacOS/secure-agent-esd"
    /// Where earlier versions installed the collector outside the bundle;
    /// `removeLegacyESHelper` deletes these.
    static let legacyESPlistPath = "/Library/LaunchDaemons/\(esCollectorPlistName)"
    static let legacyESHelperPath = "/Library/PrivilegedHelperTools/\(esCollectorLabel)"
    static let legacyESHashPath = "/Library/Application Support/secure-agent/esd.binhash"

    @Published public private(set) var isDaemonRunning = false
    @Published public private(set) var areHooksInstalled = false
    /// Nil failure alone is not a pass: no check has run until results exist.
    @Published public private(set) var hookSelfTestFailure: String?
    @Published public private(set) var hookSelfTestRunning = false
    @Published private(set) var hookSetupRunning = false
    /// Harness whose hook setup is in progress, and the step it is on.
    @Published private(set) var hookSetupHarness: String?
    @Published private(set) var hookSetupPhase: HookSetupPhase?
    /// True while the command-line symlink is being written.
    @Published private(set) var cliInstalling = false
    /// Set when the last install attempt failed. Cleared at the start of the next one.
    @Published private(set) var cliFailure: String?
    @Published private(set) var agentSetupRunning: String?
    @Published private(set) var agentSetupStatus: [String: String] = [:]
    @Published private(set) var hookSelfTestHarness: String?
    @Published public private(set) var hookProbeResults: [CoverageProbeReceiptModel] = []
    @Published private(set) var firstUseState = FirstUseSetupState()
    private var deferAutomaticTelemetry: Bool
    @Published public internal(set) var lastError: String?
    /// Local advisor: whether a model server answers on the loopback endpoint
    /// and whether the daemon config has the advisor enabled.
    @Published public private(set) var advisorEnabled = false
    @Published private(set) var modelRuntimeInstalling = false
    @Published private(set) var modelRuntimeInstallStatus = ""
    @Published private(set) var advisorPreferences = AdvisorPreferences()
    @Published private(set) var advisorPreferencesError: String?
    @Published public private(set) var systemAgentEnabled = false
    /// system_agent.auto_review: new findings go to the agent's review queue.
    @Published public private(set) var systemAgentAutoReview = false
    @Published public private(set) var systemAgentDebug = false
    @Published public private(set) var systemAgentEndpoint = "http://127.0.0.1:11434"
    @Published public private(set) var systemAgentModel = ""
    @Published private(set) var autoReviewPolicy = AutoReviewPolicy()
    @Published private(set) var autoReviewPolicyAvailable = true
    /// Last-persisted advisor config (mode/endpoint/model) — the Settings
    /// tab's restore source so the advisor persists across restarts.
    @Published public private(set) var advisorPersisted: (mode: String?, endpoint: String?, model: String?) = (nil, nil, nil)
    /// Provider names the operator disabled (from disabled_agents in
    /// config.yaml). Toggling writes the file; the daemon's config watcher
    /// picks it up on its next Load (agents must be statically configured —
    /// tagger rebuilds on restart, not hot).
    @Published public private(set) var disabledAgents: [String] = []

    /// All agent definitions shipped in the daemon's defaults (name → match
    /// strings), for the Providers tab. A test pins this list to
    /// daemon/internal/config/defaults.yaml; the app hosts classified as
    /// infra so their CLI stays the agent (claude-desktop, grok-build-ide) are
    /// not toggles.
    public static let knownAgents: [(name: String, matches: [String])] = [
        ("codex", ["codex"]),
        ("grok-build", ["grok-agents", "grok-build", "grok-agent", "/bin/grok", "cursor-agent"]),
        ("openclaw", ["openclaw"]),
        ("hermes", ["hermes-agent", "/.hermes/"]),
        ("claude", ["claude"]),
        ("opencode", ["opencode", "OpenCode Helper"]),
        ("antigravity", ["antigravity", "Antigravity Helper"]),
        ("pi", ["/bin/pi", "/pi-coding-agent/"]),
        ("buzz", ["/buzz-agent"]),
        ("ollama", ["ollama", "llama-server", "llama.cpp"]),
        ("lm-studio", ["lm studio", "lmstudio"]),
    ]

    /// Toggle one provider. Writes disabled_agents; the daemon's config
    /// watcher applies it within a few seconds.
    public func setAgentDisabled(_ name: String, disabled: Bool) {
        do {
            var off: [String] = []
            try configStore.update { text in
                let document = ConfigDocument(text)
                off = try document.list("disabled_agents") ?? []
                if disabled {
                    if !Self.isDisabled(name, in: off) { off.append(name) }
                } else {
                    off.removeAll { Self.monitoringID($0) == Self.monitoringID(name) }
                }
                return try (off.isEmpty ? document.removing("disabled_agents") : document.settingList("disabled_agents", to: off)).text
            }
            disabledAgents = off
        } catch {
            report(error)
        }
    }

    func isAgentDisabled(_ name: String) -> Bool {
        Self.isDisabled(name, in: disabledAgents)
    }

    private static func isDisabled(_ name: String, in agents: [String]) -> Bool {
        agents.contains { monitoringID($0) == monitoringID(name) }
    }

    private static func monitoringID(_ name: String) -> String {
        switch name.lowercased() {
        case "cursor": return "grok-build"
        case "cursor-ide": return "grok-build-ide"
        default: return name.lowercased()
        }
    }
    /// Neutral guidance after an advisor toggle (the daemon reads config at
    /// start, so a change needs an app restart). Not an error.
    @Published public private(set) var advisorNote: String?
    /// Registration status of the in-bundle collector daemon.
    @Published public private(set) var esServiceStatus: SMAppService.Status = .notRegistered
    /// Whether a collector installed by an earlier version (outside the
    /// bundle, same launchd label) is still present.
    @Published public private(set) var esLegacyHelperInstalled = false
    /// The file-telemetry card's stage, recomputed by `refreshESState`.
    @Published private(set) var esStage: ESStage = .notRegistered
    /// Spool mtime when this app last registered the collector; a later
    /// write proves the registered daemon holds its privacy grant.
    private var esRegisterSpoolMtime: Date?
    let esService: any ESServiceControl
    let prefs: UserDefaults
    private let esMemory: ESAutopilotMemory
    private let esPlistCheck: () -> Bool
    private let esOpenPane: (ESSettingsPane) -> Void
    /// The autopilot registers at most once per launch.
    private var esRegisterAttemptedThisLaunch = false
    /// Reads the collector's launchd job; called off the main actor.
    private let esLaunchdProbe: @Sendable () -> LaunchdProbe
    /// Whether that job's process predates the helper on disk; off the main actor.
    let esHelperStaleProbe: @Sendable (LaunchdProbe) -> Bool
    /// This copy's bundle; only the copy in /Applications manages the helper.
    let appURL: URL
    let esLocationAllowed: Bool
    /// The launchd probe behind the autopilot's re-register while it runs,
    /// and when the last one started.
    private(set) var esRepairProbe: Task<Void, Never>?
    private var esRepairProbeStarted: Date?
    /// Seconds between launchd probes; tests shorten it.
    var esRepairProbeInterval: TimeInterval = 30
    /// Re-registers this launch for an enabled service launchd held no job
    /// for (bounded by `ESAutopilot.maxMissingJobRepairs`).
    private var esMissingJobRepairs = 0
    /// The 1 s poll while a System Settings switch is pending.
    private var esPollTask: Task<Void, Never>?
    /// Telemetry Doctor results, in check order.
    @Published var doctorChecks: [DoctorCheck] = []
    @Published var doctorRunning = false
    /// Id of the check whose fix is running.
    @Published var doctorFixing: String?
    /// What the Doctor is doing. Rows read this so a run is a phase per
    /// check, not one spinner for the whole section.
    @Published var doctorActivity: DoctorActivity = .idle
    /// True while Fix all owns the activity, so a finished check does not
    /// clear the phase before the next check starts.
    var doctorFixBatch = false
    /// Loopback model servers + the curated managed list, from the daemon's
    /// /advisor/discover. Drives the Advisor settings dropdowns.
    @Published public private(set) var advisorDiscovery = AdvisorDiscovery(servers: [], managedModels: [])

    /// The advisor's default loopback endpoint (the daemon enforces loopback;
    /// the menubar only ever probes this one).
    public nonisolated static let advisorEndpoint = "http://127.0.0.1:8080"

    let daemonClient: DaemonClientProtocol
    let fm = FileManager.default
    let home: String

    private var launchAgentsDir: String { "\(home)/Library/LaunchAgents" }
    /// Path of the legacy daemon LaunchAgent. Older versions installed a
    /// KeepAlive=true agent here that respawned the daemon behind the user's
    /// back; it is now migrated away on launch (see `migrateLegacyLaunchAgent`).
    var daemonPlistPath: String { "\(launchAgentsDir)/\(Self.daemonLabel).plist" }

    /// Path to the daemon inside the app bundle. Nil when running unbundled
    /// (e.g. `swift run` during development).
    public var bundledDaemonPath: String? {
        let path = appURL
            .appendingPathComponent("Contents/Helpers/secure-agentd").path
        return fm.fileExists(atPath: path) ? path : nil
    }

    public var bundledCLIPath: String? {
        let path = appURL
            .appendingPathComponent("Contents/Helpers/secure-agent").path
        return fm.fileExists(atPath: path) ? path : nil
    }

    func installModelRuntime() async {
        guard !modelRuntimeInstalling else { return }
        guard let cli = bundledCLIPath else {
            modelRuntimeInstallStatus = "Run secure-agent model-runtime install from your checkout."
            return
        }
        modelRuntimeInstalling = true
        modelRuntimeInstallStatus = "Installing the private runtime. Model weights are not downloaded."
        defer { modelRuntimeInstalling = false }
        let result = await runProcess(cli, ["model-runtime", "install"])
        modelRuntimeInstallStatus = result.status == 0
            ? "Private runtime installed. Select a locally prepared model to enable analysis."
            : "Runtime installation failed. Run secure-agent model-runtime install for details; uv is required."
    }

    private var bundledHooksDir: String? {
        let path = appURL
            .appendingPathComponent("Contents/Resources/hooks").path
        return fm.fileExists(atPath: path) ? path : nil
    }

    public var isBundled: Bool { bundledDaemonPath != nil }

    /// Tests inject the service, defaults, plist check and pane opener;
    /// the app uses the defaults.
    init(esService: any ESServiceControl = SMAppService.daemon(plistName: SetupManager.esCollectorPlistName),
         defaults: UserDefaults = AppPreferences.shared,
         configurationHome: String? = nil,
         plistPresent: (() -> Bool)? = nil,
         openPane: ((ESSettingsPane) -> Void)? = nil,
         launchdProbe: (@Sendable () -> LaunchdProbe)? = nil,
         helperStaleProbe: (@Sendable (LaunchdProbe) -> Bool)? = nil,
         appURL: URL = Bundle.main.bundleURL,
         deferAutomaticTelemetry: Bool = false,
         daemonClient: DaemonClientProtocol = DaemonClient()) {
        self.esService = esService
        self.daemonClient = daemonClient
        home = configurationHome ?? NSHomeDirectory()
        configStore = ConfigStore(home: configurationHome ?? NSHomeDirectory())
        self.appURL = appURL
        esLocationAllowed = AppIdentity.isInstalledCopy(appURL)
        esLaunchdProbe = launchdProbe ?? { SetupManager.esLaunchdJob() }
        let helperPath = appURL.appendingPathComponent(Self.esCollectorExecutable).path
        esHelperStaleProbe = helperStaleProbe ?? { SetupManager.esHelperStale(job: $0, helperPath: helperPath) }
        prefs = defaults
        self.deferAutomaticTelemetry = deferAutomaticTelemetry
        if deferAutomaticTelemetry { defaults.set(true, forKey: Self.firstUseTelemetryConsentKey) }
        esMemory = ESAutopilotMemory(
            defaults: defaults,
            build: Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "")
        esPlistCheck = plistPresent ?? {
            FileManager.default.fileExists(atPath: Bundle.main.bundleURL
                .appendingPathComponent("Contents/Library/LaunchDaemons/\(SetupManager.esCollectorPlistName)").path)
        }
        esOpenPane = openPane ?? { pane in
            MainActor.assumeIsolated { SetupManager.openSettingsPane(pane) }
        }
        esServiceStatus = esService.status
        esLegacyHelperInstalled = fm.fileExists(atPath: Self.legacyESPlistPath)
        esStage = currentESStage()
    }

    // MARK: - State

    public func refreshState() async {
        let status = try? await daemonClient.fetchStatus()
        if let status, !hookSelfTestRunning {
            hookProbeResults = status.coverage?.probes ?? []
        }
        isDaemonRunning = DaemonSupervisor.shared.isRunning || (status?.running ?? false)
        var installed: Set<String> = []
        for harness in FirstUseSetupState.hookHarnesses where HookRegistry.selectedHooksInstalled(harness: harness, home: home) { installed.insert(harness) }
        firstUseState = FirstUseSetupState(
            daemonAvailable: status?.running == true, installedHarnesses: installed,
            configuredHarnesses: Set(Self.knownAgents.map(\.name).filter {
                fm.fileExists(atPath: HookRegistry.configurationDirectory(harness: $0, home: home))
            }),
            activeHarnesses: Set((status?.agents ?? []).filter { $0.kind != "infra" }.map(\.name)),
            probes: status?.coverage?.probes ?? [], sessions: status?.coverage?.sessions ?? [],
            sessionsUnavailable: status?.coverage == nil || status?.coverage?.sessionsStale == true,
            sessionsTruncated: status?.coverage?.sessionsTruncated == true)
        refreshESState()
        claudeRoutingApplied = ClaudeRouting.isApplied(at: Self.claudeSettingsPath)
        // ALL harnesses must carry the hook — `contains` used to announce
        // "Hooks installed" when only one of three targets had it, leaving the
        // other two unprotected while the wizard claimed otherwise. Claude Code
        // must also have the hooks REGISTERED in settings.json — files on disk
        // alone never run.
        let marketplaceInstalled = HookRegistry.Claude.marketplacePath(home: home) != nil
        areHooksInstalled = Self.hookTargets.allSatisfy { target in
            (target == NSHomeDirectory() + "/.claude/hooks" && marketplaceInstalled) || fm.fileExists(atPath: "\(target)/secret_guard.py")
        } && (claudeHooksRegistered() || marketplaceInstalled)
          && HookRegistry.GrokBuild.registered(at: Self.grokBuildHooksPath, command: Self.grokBuildHookCommand)
          && HookRegistry.selectedHooksInstalled(harness: "codex", home: home)
        let config = configDocument
        advisorEnabled = config.flag("enabled", in: "advisor")
        systemAgentEnabled = config.flag("enabled", in: "system_agent")
        systemAgentAutoReview = config.flag("auto_review", in: "system_agent")
        systemAgentDebug = config.flag("debug", in: "system_agent")
        let endpointText = (try? config.scalar("endpoint", in: "system_agent")?.text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
        systemAgentEndpoint = AdvisorPreferences.normalizedLoopback(endpointText) ?? "http://127.0.0.1:11434"
        systemAgentModel = (try? config.scalar("model", in: "system_agent")?.text.trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
        do {
            autoReviewPolicy = try AutoReviewPolicy.read(config.text)
            autoReviewPolicyAvailable = true
        } catch {
            autoReviewPolicyAvailable = false
            report(error)
        }
        advisorPersisted = AdvisorPreferences.persistedChoice(config.text)
        do {
            advisorPreferences = try AdvisorPreferences.read(config.text)
            advisorPreferencesError = nil
        } catch { advisorPreferencesError = error.localizedDescription }
        disabledAgents = (try? config.list("disabled_agents")) ?? []
        advisorDiscovery = (try? await daemonClient.fetchAdvisorDiscover())
            ?? AdvisorDiscovery(servers: [], managedModels: [])
    }

    /// Setup for one supported harness is enough; unrelated harnesses and
    /// optional capabilities do not keep first-use setup pending.
    public var needsSetup: Bool {
        isBundled && firstUseState.installedHarnesses.isEmpty
    }

    #if DEBUG
    func seedFirstUseForTesting(_ state: FirstUseSetupState) { firstUseState = state }
    #endif

    // MARK: - Local advisor

    private let configStore: ConfigStore

    /// The current file; empty when it is missing or unreadable.
    private var configDocument: ConfigDocument {
        (try? configStore.document()) ?? ConfigDocument("")
    }

    /// The chat agent is opt-in. Keep its existing endpoint and model choices
    /// intact when toggling it from Settings; the daemon reloads this live.
    public func setSystemAgentEnabled(_ enabled: Bool) {
        do {
            try configStore.update { try ConfigDocument($0).setting("enabled", to: enabled, in: "system_agent").text }
            systemAgentEnabled = enabled
        } catch {
            report(error)
        }
    }

    /// Automatic review of new findings by the chat agent; applied live.
    public func setSystemAgentAutoReview(_ on: Bool) {
        do {
            try configStore.update { try ConfigDocument($0).setting("auto_review", to: on, in: "system_agent").text }
            systemAgentAutoReview = on
        } catch {
            report(error)
        }
    }

    /// Update metadata-only diagnostics without changing other agent settings.
    public func setSystemAgentDebug(_ on: Bool) {
        do {
            try configStore.update { try ConfigDocument($0).setting("debug", to: on, in: "system_agent").text }
            systemAgentDebug = on
        } catch { report(error) }
    }

    /// Persist a validated loopback endpoint and optional chat model under `system_agent`.
    public func setSystemAgentConfig(endpoint: String, model: String) {
        guard let normalized = AdvisorPreferences.normalizedLoopback(endpoint) else {
            lastError = AdvisorPreferences.PreferenceError.endpoint.localizedDescription
            return
        }
        let cleanModel = model.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            try configStore.update { yaml in
                var doc = try ConfigDocument(yaml).setting("endpoint", raw: ConfigDocument.quoted(normalized), in: "system_agent")
                doc = cleanModel.isEmpty
                    ? try doc.removing("model", in: "system_agent")
                    : try doc.setting("model", raw: ConfigDocument.quoted(cleanModel), in: "system_agent")
                return doc.text
            }
            systemAgentEndpoint = normalized
            systemAgentModel = cleanModel
            lastError = nil
        } catch { report(error) }
    }

    /// Re-read the current file so other settings and unknown rule IDs survive.
    func setAutoReviewMinimumSeverity(_ severity: Int) {
        updateAutoReviewPolicy { $0.minimumSeverity = severity }
    }

    func setAutoReviewRule(_ rule: String, included: Bool) {
        updateAutoReviewPolicy { policy in
            policy.excludedRules.removeAll { $0 == rule }
            if !included { policy.excludedRules.append(rule) }
        }
    }

    private func updateAutoReviewPolicy(_ change: (inout AutoReviewPolicy) -> Void) {
        do {
            var policy = AutoReviewPolicy()
            try configStore.update { yaml in
                policy = try AutoReviewPolicy.read(yaml)
                change(&policy)
                return try policy.updating(yaml)
            }
            autoReviewPolicy = policy
            autoReviewPolicyAvailable = true
        } catch {
            report(error)
        }
    }

    /// Flip advisor.enabled in config.yaml. Line-based and deliberately
    /// narrow: config.yaml is user-owned, so we rewrite only the enabled line
    /// inside the advisor block, or append the whole block when absent.
    /// Writes are atomic — a torn config would be a loud daemon error.
    public func setAdvisorEnabled(_ enabled: Bool) {
        do {
            try configStore.update { try AdvisorPreferences.settingEnabled($0, enabled: enabled) }
            advisorEnabled = enabled
            advisorNote = "Automatic analysis " + (enabled ? "enabled" : "disabled") + " — applied live (daemon hot-reloads config)."
        } catch {
            report(error)
        }
    }

    public enum AdvisorMode: String, Sendable {
        case managed, existing
    }

    // MARK: - Inspection proxy (web console)

    /// Write proxy_enabled: the TOP-LEVEL key is rewritten when present (never
    /// an indented or commented lookalike) and appended otherwise. The daemon
    /// starts the proxy at boot only, so the caller is responsible for bouncing
    /// the daemon afterwards.
    public func setProxyEnabled(_ enabled: Bool) {
        do {
            try configStore.update {
                try ConfigDocument($0).setting("proxy_enabled", to: enabled, introducedBy:
                    "# Loopback inspection proxy (127.0.0.1): serves the web console and\n"
                    + "# inspects agent egress for secret leaks / prompt injection.").text
            }
        } catch {
            report(error)
        }
    }

    /// Write the full advisor block for one of the two first-class paths:
    /// managed (daemon spawns the model server; no endpoint in the file) or
    /// existing (loopback endpoint + model from the discovery dropdowns).
    /// Atomic write; the daemon applies changes live.
    public func setAdvisorConfig(mode: AdvisorMode, endpoint: String?, model: String) {
        do {
            try configStore.update {
                try AdvisorPreferences.settingModel($0, managed: mode == .managed, endpoint: endpoint, model: model)
            }
            advisorPersisted = AdvisorPreferences.persistedChoice(configDocument.text)
            advisorEnabled = true
            advisorNote = "Analysis model configured (\(mode.rawValue)) — applied live (daemon hot-reloads config)."
        } catch {
            report(error)
        }
    }

    /// The advisor config a recommendation writes: an installed model runs on
    /// the server holding it; a catalog model is run by the daemon itself.
    public nonisolated static func advisorChoice(for r: ModelRecommendationModel) -> (mode: AdvisorMode, endpoint: String?, model: String) {
        if r.source == "installed", let ep = r.endpoint {
            return (.existing, ep, r.modelID)
        }
        return (.managed, nil, r.modelID)
    }

    /// Configure and enable the advisor with a recommended model.
    public func applyRecommendation(_ r: ModelRecommendationModel) {
        let c = Self.advisorChoice(for: r)
        setAdvisorConfig(mode: c.mode, endpoint: c.endpoint, model: c.model)
    }

    func saveAdvisorPreferences(_ preferences: AdvisorPreferences) throws {
        try configStore.update { try preferences.updating($0) }
        advisorPreferences = preferences
        advisorPreferencesError = nil
        advisorNote = "Advisor settings saved — applied live."
    }

    func openAdvisorLog() {
        if let error = openDaemonLog() { advisorNote = error }
    }

    func openSystemAgentLog() {
        if let error = openDaemonLog() { lastError = error }
    }

    private func openDaemonLog() -> String? {
        let logURL = URL(fileURLWithPath: NSHomeDirectory() + "/Library/Logs/secure-agent/daemon-err.log")
        guard fm.fileExists(atPath: logURL.path) else {
            return "No daemon log yet. Start Secure Agent, then open the log."
        }
        if !NSWorkspace.shared.open(logURL) {
            return "The log could not be opened. It is at ~/Library/Logs/secure-agent/daemon-err.log."
        }
        return nil
    }

    // MARK: - Legacy LaunchAgent migration

    /// Remove the KeepAlive daemon LaunchAgent left by older versions. Those
    /// versions ran the daemon under launchd, so it respawned when killed and
    /// kept running after the menu bar app was quit. Now the app owns the
    /// daemon's lifetime directly, so any leftover agent must be torn down.
    /// launchctl runs off the main actor.
    public func migrateLegacyLaunchAgent() async {
        guard fm.fileExists(atPath: daemonPlistPath) else { return }
        let uid = getuid()
        _ = await runProcess("/bin/launchctl", ["bootout", "gui/\(uid)/\(Self.daemonLabel)"])
        try? fm.removeItem(atPath: daemonPlistPath)
        NSLog("[secure-agent] removed legacy daemon LaunchAgent")
    }

    /// Runs a helper binary off the main actor; tests replace it.
    var runProcess: @Sendable (String, [String]) async -> ProcessRunner.Result = { bin, args in
        await ProcessRunner.run(bin, args)
    }

    // MARK: - Harness hooks

    public static let hookTargets: [String] = [
        NSHomeDirectory() + "/.claude/hooks",
        NSHomeDirectory() + "/.config/secure-agent/hooks/grok-build",
        NSHomeDirectory() + "/.codex/hooks",
        NSHomeDirectory() + "/.openclaw/extensions/secure-agent",
        NSHomeDirectory() + "/.config/secure-agent/hooks/antigravity",
        NSHomeDirectory() + "/.hermes/plugins/secure-agent",
        NSHomeDirectory() + "/.config/opencode/plugins/secure-agent",
        NSHomeDirectory() + "/.config/opencode/hooks",
    ]

    public func installHooks() throws {
        guard let srcDir = bundledHooksDir else { throw SetupError.notBundled }
        lastError = nil
        // Only harnesses with a configuration directory on this Mac; one
        // failure does not stop the others.
        var failures: [String] = []
        for harness in FirstUseSetupState.hookHarnesses
        where fm.fileExists(atPath: HookRegistry.configurationDirectory(harness: harness, home: home)) {
            do { try HookRegistry.installSelectedHooks(harness: harness, bundledDir: srcDir, home: home) }
            catch { failures.append("\(harness): \(error.localizedDescription)") }
        }
        // Retain the existing optional opencode script copies.
        let target = home + "/.config/opencode/hooks"
        try fm.createDirectory(atPath: target, withIntermediateDirectories: true)
        for hook in try HookRegistry.hookFileNames(in: srcDir) {
            try Data(contentsOf: URL(fileURLWithPath: srcDir + "/" + hook))
                .write(to: URL(fileURLWithPath: target + "/" + hook), options: .atomic)
        }
        if !failures.isEmpty {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey:
                "Hooks installed, except: " + failures.joined(separator: "; ")])
        }
    }

    public func installHooks(for harness: String) throws {
        guard let source = bundledHooksDir else { throw SetupError.notBundled }
        lastError = nil
        try HookRegistry.installSelectedHooks(harness: harness, bundledDir: source, home: home)
    }

    /// Shared by setup entry points; files alone never enable OpenClaw.
    func configureHooks(for harness: String) async throws {
        guard !hookSetupRunning else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "Hook setup is already running."])
        }
        hookSetupRunning = true
        hookSetupHarness = harness
        hookSetupPhase = .installing
        defer {
            hookSetupRunning = false
            hookSetupHarness = nil
            hookSetupPhase = nil
            refreshHookInstallationState()
        }
        await Task.yield()
        try installHooks(for: harness)
        if harness == "openclaw" {
            hookSetupPhase = .registering
            try await registerOpenClawHooks()
        }
        hookSetupPhase = .checking
        guard HookRegistry.selectedHooksInstalled(harness: harness, home: home) else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey:
                "Hook installation is incomplete. Retry setup using the packaged Secure Agent app."])
        }
    }

    func refreshHookInstallationState() {
        firstUseState.installedHarnesses = Set(FirstUseSetupState.hookHarnesses.filter {
            HookRegistry.selectedHooksInstalled(harness: $0, home: home)
        })
    }

    func setUpAndOpen(_ harness: String) async {
        guard agentSetupRunning == nil else { return }
        agentSetupRunning = harness
        agentSetupStatus[harness] = nil
        lastError = nil
        defer { agentSetupRunning = nil }
        do {
            let target = try AgentLauncher.target(for: harness, home: home)
            if FirstUseSetupState.supportsHook(harness) { try await configureHooks(for: harness) }
            let routing = try await daemonClient.fetchRouting()
            guard routing.ready, let environment = routing.tunnelEnv else {
                throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "Start the monitor to finish routing setup."])
            }
            try await AgentLauncher.launch(target, harness: harness, home: home, environment: environment, runProcess: runProcess)
            agentSetupStatus[harness] = "Launch requested with routing"
        } catch { report(error) }
    }

    /// Let OpenClaw preserve its JSON5 config, includes, leases and plugin policy.
    /// Do not accept capabilities or bypass a policy rejection on the user's behalf.
    func registerOpenClawHooks() async throws {
        _ = try await inspectOpenClawHooks()
        let result = await runProcess("/usr/bin/env", openClawArguments(["plugins", "enable", "secure-agent"]))
        guard result.status == 0 else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey:
                "OpenClaw rejected plugin enablement. Review its plugin policy, then retry."])
        }
        let plugin = try await inspectOpenClawHooks()
        guard plugin["enabled"] as? Bool == true else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey:
                "OpenClaw still reports Secure Agent as disabled. Review OpenClaw's plugin policy, then retry registration."])
        }
    }

    private func inspectOpenClawHooks() async throws -> [String: Any] {
        let inspection = await runProcess("/usr/bin/env", openClawArguments(["plugins", "info", "secure-agent", "--json"]))
        let expected = URL(fileURLWithPath: HookRegistry.hookDirectory(harness: "openclaw", home: home) + "/index.mjs").resolvingSymlinksInPath()
        guard inspection.status == 0,
              let data = inspection.stdout.data(using: .utf8),
              let report = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let plugin = report["plugin"] as? [String: Any],
              plugin["id"] as? String == "secure-agent",
              let source = plugin["source"] as? String,
              URL(fileURLWithPath: source).resolvingSymlinksInPath() == expected else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey:
                "OpenClaw could not identify the installed Secure Agent plugin. Review its plugin configuration, then retry."])
        }
        return plugin
    }

    func openClawArguments(_ args: [String]) -> [String] {
        let paths = [home + "/.local/bin", home + "/.openclaw/npm/bin", home + "/.npm-global/bin",
                     "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin"] +
            (ProcessInfo.processInfo.environment["PATH"] ?? "").split(separator: ":").map(String.init).filter { $0.hasPrefix("/") }
        return ["PATH=" + paths.joined(separator: ":"), "OPENCLAW_STATE_DIR=" + home + "/.openclaw",
                "OPENCLAW_CONFIG_PATH=" + home + "/.openclaw/openclaw.json", "openclaw"] + args
    }

    func hookDirectories() -> [String] {
        [
            home + "/.claude/hooks",
            home + "/.config/secure-agent/hooks/grok-build",
            home + "/.cursor/hooks",
            home + "/.codex/hooks",
            home + "/.openclaw/extensions/secure-agent",
            home + "/.config/secure-agent/hooks/antigravity",
            home + "/.gemini/secure-agent/hooks",
            home + "/.hermes/plugins/secure-agent",
            home + "/.config/opencode/plugins/secure-agent",
            home + "/.config/opencode/hooks",
        ]
    }

    /// Brings already-installed hook copies up to the bundled versions so an
    /// app update reaches the scripts the harnesses run. Only targets that
    /// already carry a managed guard script are refreshed; settings.json is not touched.
    public func refreshInstalledHooks() {
        guard let srcDir = bundledHooksDir else { return }
        for target in hookDirectories() where fm.fileExists(atPath: "\(target)/secret_guard.py") || fm.fileExists(atPath: "\(target)/harness_guard.py") {
            do {
                if let harness = ["hermes", "opencode"].first(where: { HookRegistry.hookDirectory(harness: $0, home: home) == target }) {
                    try HookRegistry.installAdditionalHooks(harness: harness, bundledDir: srcDir, home: home, register: false)
                    continue
                }
                if target == HookRegistry.hookDirectory(harness: "openclaw", home: home) {
                    try HookRegistry.installSelectedHooks(harness: "openclaw", bundledDir: srcDir, home: home)
                    continue
                }
                let refreshed = try HookRegistry.refreshInstalledHooks(bundledDir: srcDir, installedDir: target)
                if !refreshed.isEmpty {
                    NSLog("[secure-agent] refreshed hooks in \(target): \(refreshed.joined(separator: ", "))")
                }
            } catch {
                NSLog("[secure-agent] hook refresh failed for \(target): \(error.localizedDescription)")
            }
        }
    }

    // MARK: - Harness hook registration (Claude Code settings.json)

    public static var claudeSettingsPath: String { NSHomeDirectory() + "/.claude/settings.json" }

    /// The command Claude Code runs for guarded tool calls.
    public static var claudeHookCommand: String {
        "python3 \(NSHomeDirectory())/.claude/hooks/secret_guard.py"
    }

    /// Merge PreToolUse + PostToolUse entries into ~/.claude/settings.json.
    /// Merge, never clobber: the user's other hooks and settings stay
    /// untouched. Backup first, atomic write — a torn settings file would
    /// break the user's whole harness, not just us. Idempotent.
    public func registerClaudeHooks() throws {
        try HookRegistry.Claude.register(at: Self.claudeSettingsPath, command: Self.claudeHookCommand)
    }

    /// Whether Claude Code's settings reference the guard for both events.
    public func claudeHooksRegistered() -> Bool {
        HookRegistry.Claude.registered(at: Self.claudeSettingsPath)
    }

    /// Remove our registrations (uninstall), leaving other hooks untouched.
    public func unregisterClaudeHooks() throws {
        try HookRegistry.Claude.unregister(at: Self.claudeSettingsPath)
    }

    // MARK: - Grok Build native tool hooks

    public static var grokBuildHooksPath: String { HookRegistry.GrokBuild.hooksPath(home: NSHomeDirectory()) }
    public static var grokBuildHookCommand: String {
        HookRegistry.selectedHookCommand(harness: "grok-build", home: NSHomeDirectory())
    }

    // MARK: - Legacy Cursor native tool hooks

    public static var cursorHooksPath: String { NSHomeDirectory() + "/.cursor/hooks.json" }
    public static var cursorHookCommand: String {
        let path = NSHomeDirectory() + "/.cursor/hooks/secret_guard.py"
        return "python3 '" + path.replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
    }

    /// Run the self-test and publish the outcome to the wizard UI.
    public func runHookSelfTest(harness: String? = nil) async {
        guard !hookSelfTestRunning else { return }
        hookSelfTestRunning = true
        hookSelfTestHarness = harness
        hookProbeResults.removeAll { harness == nil || $0.harness == harness }
        defer {
            hookSelfTestRunning = false
            hookSelfTestHarness = nil
        }
        hookSelfTestFailure = await selfTestHooks(harness: harness)
        await refreshState()
    }

    /// Fire a synthetic guarded tool call through the installed hook and check
    /// it answers. A green check here means: python3 present, hook executable,
    /// protocol intact — the whole chain a silent failure would otherwise hide.
    /// Returns nil on success, or a human-readable reason on failure.
    public func selfTestHooks(harness: String? = nil) async -> String? {
        let client = daemonClient
        let home = fm.homeDirectoryForCurrentUser.path
        let marketplaceEnabled = HookRegistry.Claude.marketplaceEnabled(home: home)
        var failures: [String] = []
        if (harness == nil || harness == "claude") && marketplaceEnabled {
            if HookRegistry.Claude.nativeRoutePresent(home: home) {
                failures.append("claude: Both marketplace and manual hooks are configured. Remove one route, then start a new Claude session and check its recorded session coverage.")
            } else {
                failures.append("claude: Start a new Claude session and check its recorded session coverage.")
            }
        }
        let harnesses = ["claude", "grok-build"].filter {
            (harness == nil || $0 == harness) && !($0 == "claude" && marketplaceEnabled)
                && fm.fileExists(atPath: HookRegistry.hookDirectory(harness: $0, home: home) + "/secret_guard.py")
        }
        if harnesses.isEmpty && failures.isEmpty { return "Install Claude or Grok Build hooks to check the guard path. Other agents retain their supported observational coverage." }
        for harness in harnesses {
            do {
                let challenge = try await client.startCoverageProbe(harness: harness)
                var env = ProcessInfo.processInfo.environment
                env["SECURE_AGENT_PROBE_ID"] = challenge.id
                env["SECURE_AGENT_HARNESS"] = harness
                env["SECURE_AGENT_SOCK"] = client.socketPath
                let failure = await HookRegistry.selfTestHook(at: challenge.hookPath, environment: env)
                let receipt = try await client.finishCoverageProbe(id: challenge.id, passed: failure == nil)
                hookProbeResults.append(receipt)
                if let failure { failures.append("\(harness): \(failure)") }
                else if receipt.state != "passed" { failures.append("\(harness): \(receipt.detail)") }
            } catch {
                failures.append("\(harness): the daemon check could not complete. Restart Secure Agent and recheck installed hooks.")
            }
        }
        return failures.isEmpty ? nil : failures.joined(separator: "\n")
    }

    // MARK: - Login item

    public func enableLoginItem() throws {
        lastError = nil
        if SMAppService.mainApp.status != .enabled {
            try SMAppService.mainApp.register()
        }
    }

    /// The toggle must go both ways — a one-way "Open at Login" is a trap.
    public func disableLoginItem() throws {
        lastError = nil
        if SMAppService.mainApp.status == .enabled {
            try SMAppService.mainApp.unregister()
        }
    }

    public var isLoginItemEnabled: Bool {
        SMAppService.mainApp.status == .enabled
    }

    // MARK: - Privileged ES collector

    /// Whether the collector daemon is registered and allowed to run
    /// (regardless of whether it holds its privacy grant yet).
    public var esCollectorDaemonInstalled: Bool {
        esService.status == .enabled
    }

    /// Whether the spool has data at all (some collector build wrote it).
    public var isESCollectorInstalled: Bool {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: Self.esSpoolPath),
              let size = attrs[.size] as? UInt64, size > 0 else { return false }
        return true
    }

    /// Whether the collector holds its privacy grant: the spool has data
    /// and, when this app registered the collector, was written after that.
    public var esSpoolFlowing: Bool {
        isESCollectorInstalled &&
            Self.regrantResolved(installSpoolMtime: esRegisterSpoolMtime, currentSpoolMtime: esSpoolMtime())
    }

    /// Whether the collector executable is newer than the last spool write:
    /// an ad-hoc signed build's privacy grant is bound to the build that
    /// received it, so a replaced executable stays dark until re-granted.
    public var esHelperReplaced: Bool {
        guard let spool = esSpoolMtime(), let helper = esHelperMtime() else { return false }
        return !Self.regrantResolved(installSpoolMtime: helper, currentSpoolMtime: spool)
    }

    /// The privileged collector's spool, written as root and readable here.
    public nonisolated static let esSpoolPath = "/var/db/secure-agent/es-spool.jsonl"

    private func esSpoolMtime() -> Date? {
        (try? fm.attributesOfItem(atPath: Self.esSpoolPath))?[.modificationDate] as? Date
    }

    private func esHelperMtime() -> Date? {
        let path = Bundle.main.bundleURL.appendingPathComponent(Self.esCollectorExecutable).path
        return (try? fm.attributesOfItem(atPath: path))?[.modificationDate] as? Date
    }

    /// The grant is proven once the spool is written after `installSpoolMtime`.
    public nonisolated static func regrantResolved(installSpoolMtime: Date?, currentSpoolMtime: Date?) -> Bool {
        guard let current = currentSpoolMtime else { return false }
        guard let installed = installSpoolMtime else { return true }
        return current > installed
    }

    /// The card's Enable: clears the user's Remove and registers the
    /// in-bundle collector daemon.
    public func installESCollector() throws {
        guard esLocationAllowed else { throw SetupError.notInstalledCopy }
        try configStore.update { try ConfigDocument($0).setting("file_telemetry_enabled", to: true).text }
        lastError = nil
        deferAutomaticTelemetry = false
        prefs.set(false, forKey: Self.firstUseTelemetryConsentKey)
        esMemory.userDisabled = false
        try registerESService()
        refreshESState()
    }

    /// A first registration leaves the daemon awaiting the user's approval in
    /// Login Items; that is the expected outcome, not an error.
    private func registerESService() throws {
        guard esLocationAllowed else { throw SetupError.notInstalledCopy }
        esRegisterSpoolMtime = esSpoolMtime()
        do {
            try esService.register()
        } catch {
            esServiceStatus = esService.status
            guard esServiceStatus == .requiresApproval else { throw error }
        }
        esServiceStatus = esService.status
    }

    /// Whether the bundle carries the collector's launchd plist.
    var esPlistPresent: Bool { esPlistCheck() }

    private func currentESStage() -> ESStage {
        if !esLocationAllowed { return .wrongLocation }
        if esLegacyHelperInstalled { return .legacyInstalled }
        return esCardState(status: esServiceStatus, plistPresent: esPlistPresent,
                           tccGranted: esSpoolFlowing, helperReplaced: esHelperReplaced)
    }

    /// Re-reads the collector's registration, recomputes the card stage, runs
    /// one autopilot step, and starts or stops the 1 s poll. Runs at launch,
    /// on every `refreshState`, and on each poll tick.
    public func refreshESState() {
        // Assign only on change: the poll ticks every second and every
        // @Published write re-renders each observing view.
        let status = esService.status
        if status != esServiceStatus { esServiceStatus = status }
        let legacy = fm.fileExists(atPath: Self.legacyESPlistPath)
        if legacy != esLegacyHelperInstalled { esLegacyHelperInstalled = legacy }
        let stage = currentESStage()
        if stage != esStage { esStage = stage }
        runESAutopilot()
        if !deferAutomaticTelemetry { repairStuckESJob() }
        manageESPoll()
    }

    /// Executes `ESAutopilot.decide`. Each action flips the flag that
    /// suppresses it (attempted this launch, pane opened for this build), so
    /// the follow-up step after a registration terminates.
    private func runESAutopilot() {
        guard !deferAutomaticTelemetry else { return }
        let action = ESAutopilot.decide(stage: esStage, userDisabled: esUserDisabled,
                                        attemptedThisLaunch: esRegisterAttemptedThisLaunch,
                                        panesOpenedForBuild: esMemory.panesOpenedForBuild)
        switch action {
        case .none:
            return
        case .register:
            esRegisterAttemptedThisLaunch = true
            do {
                try registerESService()
            } catch {
                lastError = "file telemetry: \(error.localizedDescription)"
            }
            esStage = currentESStage()
            runESAutopilot()
        case .open(let pane):
            esMemory.markOpened(pane)
            esOpenPane(pane)
        }
    }

    /// Re-registers when the service is enabled but launchd will not start its
    /// job: once per launch for a refused or stale job, and up to
    /// `ESAutopilot.maxMissingJobRepairs` times while launchd holds no job,
    /// since this launch's own registration can leave it that way. The
    /// launchd probe runs off the main actor, one at a time, at most every
    /// `esRepairProbeInterval`.
    private func repairStuckESJob() {
        guard esLocationAllowed, esRepairProbe == nil, !esUserDisabled, esServiceStatus == .enabled,
              !esRegisterAttemptedThisLaunch || esMissingJobRepairs < ESAutopilot.maxMissingJobRepairs,
              esRepairProbeStarted.map({ Date().timeIntervalSince($0) >= esRepairProbeInterval }) ?? true else { return }
        esRepairProbeStarted = Date()
        let probe = esLaunchdProbe
        let staleProbe = esHelperStaleProbe
        esRepairProbe = Task { [weak self] in
            let (job, stale) = await Task.detached { () -> (LaunchdProbe, Bool) in
                let job = probe()
                return (job, staleProbe(job))
            }.value
            guard let self else { return }
            if ESAutopilot.needsReregister(serviceStatus: self.esService.status,
                                           userDisabled: self.esUserDisabled,
                                           attemptedThisLaunch: self.esRegisterAttemptedThisLaunch,
                                           launchd: job, helperStale: stale,
                                           missingJobRepairs: self.esMissingJobRepairs) {
                if job == .notFound { self.esMissingJobRepairs += 1 }
                await self.reregisterESService()
            }
            // Cleared after the re-register: the refresh it runs must not
            // start a second probe while this one is still repairing.
            self.esRepairProbe = nil
        }
    }

    /// Unregisters and registers the collector again: the Doctor's
    /// Re-register, the autopilot's repair and `secure-agent://telemetry/repair`.
    /// Counts as this launch's registration attempt.
    public func reregisterESService() async {
        guard esLocationAllowed else {
            report(SetupError.notInstalledCopy)
            return
        }
        esRegisterAttemptedThisLaunch = true
        do {
            try? esService.unregister()
            await waitForESUnregister()
            try installESCollector()
        } catch { report(error) }
    }

    /// macOS applies an unregister after the call returns: a register before
    /// then finds the item still enabled and fails, leaving the service
    /// unregistered. Waits up to 5 s for the status to leave `.enabled`.
    private func waitForESUnregister() async {
        let deadline = Date().addingTimeInterval(5)
        while esService.status == .enabled, Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
    }

    /// Polls once a second while the stage waits on a System Settings switch
    /// and the user has not removed file telemetry; stops otherwise.
    private func manageESPoll() {
        let wanted = esStage.awaitsUser && !esUserDisabled && !deferAutomaticTelemetry
        if wanted, esPollTask == nil {
            esPollTask = Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    guard let self, self.esPollTask != nil else { return }
                    self.refreshESState()
                }
            }
        } else if !wanted, let task = esPollTask {
            task.cancel()
            esPollTask = nil
        }
    }

    /// The autopilot's pane opener: the pane plus a notification naming the
    /// switch to flip.
    private static func openSettingsPane(_ pane: ESSettingsPane) {
        switch pane {
        case .loginItems:
            SMAppService.openSystemSettingsLoginItems()
            NotificationManager.shared.sendSetupNotification(
                "Turn on Secure Agent's file-telemetry service in Login Items",
                identifier: "secure-agent.setup.login-items")
        case .fullDiskAccess:
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                NSWorkspace.shared.open(url)
            }
            NotificationManager.shared.sendSetupNotification(
                "Turn on Secure Agent in Full Disk Access",
                identifier: "secure-agent.setup.full-disk-access")
        }
    }

    /// Escapes a shell command into an AppleScript string literal.
    private func shellAppleScriptLiteral(_ s: String) -> String {
        "\"\(s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\""
    }

    /// Async wrapper for the guided card (throws so the caller can poll on
    /// success only).
    public func installESCollectorAsync() async throws {
        try installESCollector()
    }

    /// Deep-link System Settings → Full Disk Access, where the collector
    /// appears as Secure Agent.
    public func openESPermissions() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    /// Opens System Settings → Login Items, where a registered daemon awaits
    /// approval.
    public func openESLoginItems() {
        SMAppService.openSystemSettingsLoginItems()
    }

    /// Unregisters the collector daemon. Also called by uninstallAll.
    public func uninstallESCollector() throws {
        lastError = nil
        try esService.unregister()
        esServiceStatus = esService.status
    }

    /// The card's Remove: records the user's choice so the autopilot stops
    /// registering, then unregisters.
    public func removeESCollector() throws {
        try configStore.update { try ConfigDocument($0).setting("file_telemetry_enabled", to: false).text }
        esMemory.userDisabled = true
        defer { refreshESState() }
        try uninstallESCollector()
    }

    /// Whether the user removed file telemetry (cleared by Enable).
    var esUserDisabled: Bool {
        if let choice = try? configStore.document().scalar("file_telemetry_enabled"),
           ["true", "false"].contains(choice.text) { return choice.text == "false" }
        return esMemory.userDisabled
    }

    /// Bring an explicit opt-out from older app preferences into daemon config.
    func migrateTelemetryChoice() {
        guard esMemory.userDisabled || deferAutomaticTelemetry else { return }
        do {
            try configStore.update { text in
                let document = ConfigDocument(text)
                guard try document.scalar("file_telemetry_enabled") == nil else { return text }
                return try document.setting("file_telemetry_enabled", to: false).text
            }
        } catch { report(error) }
    }

    /// Removes the collector an earlier version installed outside the bundle
    /// (it shares the launchd label with the in-bundle daemon): boot out the
    /// job, delete its plist, helper binary and integrity hash. The only
    /// admin prompt in the app.
    public func removeLegacyESHelper() async {
        lastError = nil
        let plist = Self.legacyESPlistPath
        let shell =
            "launchctl bootout system '\(plist)' 2>/dev/null;" +
            " rm -f '\(plist)' '\(Self.legacyESHelperPath)' '\(Self.legacyESHashPath)'"
        let script = "do shell script \(shellAppleScriptLiteral(shell)) with administrator privileges"
        _ = await runAppleScriptAdmin(script)
        esLegacyHelperInstalled = fm.fileExists(atPath: plist)
    }

    /// Runs an AppleScript that shells out with administrator privileges, off
    /// the main actor: the prompt can stay open for minutes. Returns false on
    /// user-cancel or failure. The password never passes through our process —
    /// Apple's SecurityAgent prompt owns it.
    private func runAppleScriptAdmin(_ script: String) async -> Bool {
        let result = await runProcess("/usr/bin/osascript", ["-e", script])
        guard result.status == 0 else {
            if !result.stderr.contains("User canceled") {
                lastError = "old helper removal failed: \(result.stderr.prefix(160))"
            }
            return false
        }
        return true
    }

    // MARK: - CLI symlink

    /// Where `secure-agent` is linked for the user's shell.
    public var cliLinkPath: String { "\(home)/.local/bin/secure-agent" }

    /// What is at `~/.local/bin/secure-agent` right now.
    public func cliLinkState() -> CLILinkState {
        Self.cliLinkState(bundledCLI: bundledCLIPath, linkPath: cliLinkPath)
    }

    static func cliLinkState(bundledCLI: String?, linkPath: String, fileManager: FileManager = .default) -> CLILinkState {
        guard let bundledCLI else { return .unavailable }
        let wanted = URL(fileURLWithPath: bundledCLI).standardizedFileURL.path
        if let dest = try? fileManager.destinationOfSymbolicLink(atPath: linkPath) {
            let base = URL(fileURLWithPath: linkPath).deletingLastPathComponent()
            let resolved = URL(fileURLWithPath: dest, relativeTo: base).standardizedFileURL.path
            return resolved == wanted ? .installed : .otherLink
        }
        return fileManager.fileExists(atPath: linkPath) ? .otherFile : .missing
    }

    /// Links this app's `secure-agent` into `~/.local/bin` and publishes the result.
    public func installCLI() async {
        guard !cliInstalling else { return }
        cliInstalling = true
        cliFailure = nil
        lastError = nil
        defer { cliInstalling = false }
        await Task.yield()
        do {
            try installCLILink()
        } catch {
            cliFailure = error.localizedDescription
        }
    }

    private func installCLILink() throws {
        guard let cliPath = bundledCLIPath else { throw SetupError.notBundled }
        let binDir = "\(home)/.local/bin"
        try fm.createDirectory(atPath: binDir, withIntermediateDirectories: true)
        let link = cliLinkPath
        if (try? fm.destinationOfSymbolicLink(atPath: link)) != nil {
            if cliLinkState() == .installed { return }
            try Self.replaceCLISymlink(at: link, target: cliPath)
        } else if fm.fileExists(atPath: link) {
            throw NSError(domain: "SetupManager", code: 6, userInfo: [NSLocalizedDescriptionKey: "A file or directory already exists at \(link). Move it before installing the CLI."])
        } else {
            // Creation fails if another item appears at the destination.
            try fm.createSymbolicLink(atPath: link, withDestinationPath: cliPath)
        }
    }

    static func replaceCLISymlink(at link: String, target: String,
                                  swap: (String, String) -> Int32 = { renamex_np($0, $1, UInt32(RENAME_SWAP)) }) throws {
        let fm = FileManager.default
        let temporary = (link as NSString).deletingLastPathComponent + "/.secure-agent-" + UUID().uuidString
        try fm.createSymbolicLink(atPath: temporary, withDestinationPath: target)
        guard swap(temporary, link) == 0 else {
            let failure = errno
            if (try? fm.destinationOfSymbolicLink(atPath: temporary)) == target { _ = unlink(temporary) }
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(failure), userInfo: [NSLocalizedDescriptionKey: "Could not replace the existing CLI link at \(link): \(String(cString: strerror(failure)))"])
        }
        guard (try? fm.destinationOfSymbolicLink(atPath: temporary)) != nil else {
            guard (try? fm.destinationOfSymbolicLink(atPath: link)) == target,
                  swap(temporary, link) == 0 else {
                throw NSError(domain: "SetupManager", code: 6, userInfo: [NSLocalizedDescriptionKey: "The existing item was preserved at \(temporary). Restore it to \(link) before retrying."])
            }
            guard (try? fm.destinationOfSymbolicLink(atPath: temporary)) == target else {
                throw NSError(domain: "SetupManager", code: 6, userInfo: [NSLocalizedDescriptionKey: "Another item was preserved at \(temporary). Restore it before retrying."])
            }
            _ = unlink(temporary)
            throw NSError(domain: "SetupManager", code: 6, userInfo: [NSLocalizedDescriptionKey: "A file or directory appeared at \(link). Move it before installing the CLI."])
        }
        // Only unlink the displaced symlink; never recursively remove an item.
        _ = unlink(temporary)
    }

    // MARK: - Agent routing (opt-in proxy)

    /// The daemon writes this sourceable snippet on startup; the app only points
    /// the user at it. Sourcing it is the user's own opt-in — we never edit a
    /// shell rc or the system trust store.
    public var agentRoutingSnippetPath: String {
        "\(home)/.config/secure-agent/agent-env.sh"
    }

    public var isAgentRoutingConfigured: Bool {
        fm.fileExists(atPath: agentRoutingSnippetPath)
    }

    public var agentRoutingSourceCommand: String {
        "source ~/.config/secure-agent/agent-env.sh"
    }

    public func copyAgentRoutingCommand() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(agentRoutingSourceCommand, forType: .string)
    }

    public func revealAgentRoutingSnippet() {
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: agentRoutingSnippetPath)])
    }

    // MARK: - Secret registry (fingerprints)

    @Published public private(set) var registeredSecrets: [String] = []
    @Published public private(set) var didRegisterSecrets = false

    /// Ask the daemon to scan the configured sources and register HMAC-only
    /// fingerprints of the user's secrets, activating the highest-precision
    /// detection layer. Never sees or stores plaintext.
    public func registerSecrets() async {
        lastError = nil
        do {
            registeredSecrets = try await daemonClient.registerSecrets()
            didRegisterSecrets = true
        } catch {
            report(error)
        }
    }

    @Published public internal(set) var didGuardClassics = false

    // MARK: - Claude Code routing

    /// The operator's choice to route Claude Code through the proxy. The app
    /// re-applies it at launch when Claude is stopped and withdraws it at quit.
    static let routeClaudeCodeKey = "routeClaudeCode"

    /// Whether ~/.claude/settings.json carries Secure Agent's routing now.
    @Published public private(set) var claudeRoutingApplied = false
    @Published public private(set) var claudeRoutingChanging = false

    /// Turns routing on (fetches the running daemon's environment and writes
    /// it) or off, and records the choice.
    public func setClaudeRouting(_ on: Bool) async {
        guard !claudeRoutingChanging else { return }
        claudeRoutingChanging = true
        defer { claudeRoutingChanging = false }
        lastError = nil
        do {
            if on {
                let info = try await daemonClient.fetchRouting()
                try ClaudeRouting.update(at: Self.claudeSettingsPath, info: info)
            } else {
                try ClaudeRouting.update(at: Self.claudeSettingsPath, info: nil)
            }
            prefs.set(on, forKey: Self.routeClaudeCodeKey)
        } catch {
            report(error)
        }
        claudeRoutingApplied = ClaudeRouting.isApplied(at: Self.claudeSettingsPath)
    }

    /// At launch: when routing is on, write the running daemon's port and
    /// token again. The child daemon may still be starting, so this waits up
    /// to 10 s for it. Never apply network settings to a running Claude client.
    public func reapplyClaudeRouting() async {
        guard !claudeRoutingChanging, prefs.bool(forKey: Self.routeClaudeCodeKey) else { return }
        claudeRoutingChanging = true
        defer {
            claudeRoutingChanging = false
            claudeRoutingApplied = ClaudeRouting.isApplied(at: Self.claudeSettingsPath)
        }
        for _ in 0..<20 {
            if let info = try? await daemonClient.fetchRouting(), info.ready {
                do {
                    try ClaudeRouting.update(at: Self.claudeSettingsPath, info: info)
                } catch {
                    report(error)
                }
                return
            }
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
    }

    /// At quit: take routing back out of Claude Code's settings so new
    /// sessions reach the network directly while Secure Agent is not running.
    /// The choice is kept for the next launch.
    public func withdrawClaudeRouting() {
        try? ClaudeRouting.remove(at: Self.claudeSettingsPath)
    }

    // MARK: - Helpers

    /// Runs a command to completion, or terminates it after `timeout`
    /// seconds and returns -1.
    @discardableResult
    static func run(_ args: [String], timeout: TimeInterval? = nil) -> Int32 {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
        } catch {
            return -1
        }
        if let timeout {
            let deadline = Date().addingTimeInterval(timeout)
            while p.isRunning && Date() < deadline { usleep(50_000) }
            if p.isRunning {
                p.terminate()
                p.waitUntilExit()
                return -1
            }
        }
        p.waitUntilExit()
        return p.terminationStatus
    }

    public func report(_ error: Error) {
        lastError = error.localizedDescription
    }

    public enum SetupError: LocalizedError {
        case notBundled
        case notInstalledCopy

        public var errorDescription: String? {
            switch self {
            case .notBundled:
                return "This copy of Secure Agent is not running from its app bundle. Drag Secure Agent.app to /Applications and relaunch it."
            case .notInstalledCopy:
                return AppIdentity.wrongLocationMessage
            }
        }
    }
}

/// What `~/.local/bin/secure-agent` points at, relative to this app's command.
public enum CLILinkState: Equatable {
    case unavailable
    case missing
    case installed
    case otherFile
    case otherLink

    var headline: String {
        switch self {
        case .unavailable: return "Not in this copy"
        case .missing: return "Not installed"
        case .installed: return "Installed"
        case .otherFile: return "A file or directory is there"
        case .otherLink: return "A different link is there"
        }
    }

    var detail: String {
        switch self {
        case .unavailable: return "Use the Secure Agent app in Applications."
        case .missing: return "~/.local/bin/secure-agent"
        case .installed: return "~/.local/bin/secure-agent"
        case .otherFile: return "Move the existing file or directory before installing."
        case .otherLink: return "Install replaces the existing link with this app's command."
        }
    }

    var symbol: String {
        switch self {
        case .unavailable, .otherFile, .otherLink: return "exclamationmark.triangle.fill"
        case .missing: return "circle"
        case .installed: return "checkmark.circle.fill"
        }
    }
}
