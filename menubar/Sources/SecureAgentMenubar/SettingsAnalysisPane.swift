import SwiftUI

extension SettingsView {
    // MARK: Local model (unified Analysis, Finding Review, and Chat)

    private static let customServerTag = "__custom__"

    var localModelPane: some View {
        Form {
            localModelSections
                .disabled(!advisorSelectionInitialized)
            setupError
        }
        .formStyle(.grouped)
    }

    // SettingsView owns this draft so navigating away never restores over
    // unapplied edits. A fresh window hydrates once from persisted config.
    func initializeAdvisorSelection() {
        guard !advisorSelectionInitialized else {
            fillEmptyAdvisorSelections()
            return
        }
        advisorSelectionInitialized = true
        let persisted = setup.advisorPersisted
        if let mode = persisted.mode {
            advisorMode = mode == "managed" ? .managed : .existing
        }
        if let endpoint = persisted.endpoint {
            selectedServerID = AdvisorPreferences.normalizedLoopback(endpoint) ?? endpoint
            if serverAddressDraft.isEmpty { serverAddressDraft = AdvisorPreferences.displayAddress(endpoint) }
        }
        if let model = persisted.model, !model.isEmpty {
            if persisted.mode == "managed" {
                selectedManagedModel = model
            } else {
                selectedModel = model
            }
        }
        if persisted.mode == nil {
            if let recommendation = setup.advisorDiscovery.recommended {
                let choice = SetupManager.advisorChoice(for: recommendation)
                advisorMode = choice.mode
                if choice.mode == .managed {
                    selectedManagedModel = choice.model
                } else {
                    selectedServerID = AdvisorPreferences.normalizedLoopback(choice.endpoint ?? "") ?? (choice.endpoint ?? "")
                    if let endpoint = choice.endpoint { serverAddressDraft = AdvisorPreferences.displayAddress(endpoint) }
                    selectedModel = choice.model
                }
            } else if setup.advisorDiscovery.servers.contains(where: { $0.models.contains(where: AdvisorModelList.isChat) }) {
                advisorMode = .existing
            } else if setup.systemAgentEnabled {
                advisorMode = .existing
                let ep = AdvisorPreferences.normalizedLoopback(setup.systemAgentEndpoint) ?? "http://127.0.0.1:11434"
                selectedServerID = ep
                serverAddressDraft = AdvisorPreferences.displayAddress(ep)
                selectedModel = setup.systemAgentModel
            }
        }
        if serverAddressDraft.isEmpty {
            let ep = AdvisorPreferences.normalizedLoopback(setup.systemAgentEndpoint) ?? "http://127.0.0.1:11434"
            serverAddressDraft = AdvisorPreferences.displayAddress(ep)
            selectedServerID = ep
        }
        if selectedModel.isEmpty && !setup.systemAgentModel.isEmpty {
            selectedModel = setup.systemAgentModel
        }
        fillEmptyAdvisorSelections()
    }

    func fillEmptyAdvisorSelections() {
        let discovery = setup.advisorDiscovery
        if selectedManagedModel.isEmpty { selectedManagedModel = discovery.managedModels.first ?? "" }
        if serverAddressDraft.isEmpty, let first = discovery.servers.first {
            serverAddressDraft = AdvisorPreferences.displayAddress(first.endpoint)
            selectedServerID = AdvisorPreferences.normalizedLoopback(first.endpoint) ?? first.endpoint
        }
        if selectedModel.isEmpty {
            let server = discovery.servers.first {
                AdvisorPreferences.normalizedLoopback($0.endpoint) == AdvisorPreferences.normalizedLoopback(serverAddressDraft)
            }
            selectedModel = AdvisorModelList.preferred(in: server?.models ?? [], keeping: "")
        }
    }

    /// Point the pickers at a recommendation and apply it.
    private func useRecommendation(_ r: ModelRecommendationModel) {
        let c = SetupManager.advisorChoice(for: r)
        advisorMode = c.mode
        if c.mode == .managed {
            selectedManagedModel = c.model
        } else {
            if let endpoint = c.endpoint {
                selectedServerID = AdvisorPreferences.normalizedLoopback(endpoint) ?? endpoint
                serverAddressDraft = AdvisorPreferences.displayAddress(endpoint)
            }
            selectedModel = c.model
            setup.setSystemAgentConfig(endpoint: c.endpoint ?? setup.systemAgentEndpoint, model: c.model)
        }
        setup.applyRecommendation(r)
    }

    private var analysisUnapplied: Bool {
        guard setup.advisorEnabled else { return false }
        let saved = setup.advisorPersisted
        let savedMode: SetupManager.AdvisorMode? = switch saved.mode {
        case "managed": .managed
        case "existing": .existing
        case nil: nil
        default: nil
        }
        if savedMode != advisorMode { return true }
        let savedModel = saved.model?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        switch advisorMode {
        case .managed:
            return selectedManagedModel.trimmingCharacters(in: .whitespacesAndNewlines) != savedModel
        case .existing:
            let savedEndpoint = AdvisorPreferences.normalizedLoopback(saved.endpoint ?? "")
            let draft = AdvisorPreferences.normalizedLoopback(serverAddressDraft)
            return draft != savedEndpoint || selectedModel.trimmingCharacters(in: .whitespacesAndNewlines) != savedModel
        }
    }

    private var analysisStatus: AnalysisStanding {
        let health = state.advisorHealth.map {
            AnalysisStanding.Health(
                enabled: $0.enabled, circuitOpen: $0.circuitOpen == true,
                lastError: $0.lastError ?? "", queueDepth: $0.queueDepth ?? 0,
                model: $0.model ?? "", state: $0.state ?? "")
        }
        let saved = setup.advisorPersisted
        return AnalysisStanding.report(
            configured: setup.advisorEnabled, mode: saved.mode, endpoint: saved.endpoint, model: saved.model,
            health: health, reported: state.status != nil, unapplied: analysisUnapplied)
    }

    private var localModelStanding: (symbol: String, tint: Color, headline: String, detail: String) {
        if setup.advisorEnabled {
            let standing = analysisStatus
            var detail = standing.detail
            var activeExtras: [String] = []
            if setup.systemAgentEnabled { activeExtras.append("Chat on") }
            if setup.systemAgentEnabled && setup.systemAgentAutoReview { activeExtras.append("Auto-review on") }
            if !activeExtras.isEmpty {
                detail += " · " + activeExtras.joined(separator: " · ")
            }
            return (standing.symbol, analysisTint(standing.kind), standing.headline, detail)
        }
        if setup.systemAgentEnabled {
            let addr = AdvisorPreferences.displayAddress(setup.systemAgentEndpoint)
            let modelSuffix = setup.systemAgentModel.isEmpty ? "" : " · \(setup.systemAgentModel)"
            let headline = setup.systemAgentAutoReview ? "Chat & finding review on" : "Chat on"
            return ("checkmark.circle.fill", .ok, headline, "\(addr)\(modelSuffix)")
        }
        return ("cpu", .secondary, "Off",
                "No local model feature is active. Choose a model below or use a recommendation to enable analysis, review, or chat.")
    }

    private func analysisTint(_ kind: AnalysisStanding.Kind) -> Color {
        switch kind {
        case .off: return .secondary
        case .on: return .ok
        case .working: return .brand
        case .paused: return .bad
        case .notRunning, .unreported: return .warn
        }
    }

    private func serverKindLabel(_ kind: String) -> String {
        switch kind {
        case "ollama": "Ollama"
        case "mlx-agent": "mlx-agent"
        case "mlx-lm": "MLX-LM"
        default: "Local server"
        }
    }

    @ViewBuilder
    private func existingModelPicker(_ server: DiscoveredServerModel?) -> some View {
        if let server, !server.models.isEmpty {
            let groups = AdvisorModelList.ordered(server.models)
            Picker("Model", selection: $selectedModel) {
                if !selectedModel.isEmpty && !server.models.contains(selectedModel) {
                    Text(selectedModel).tag(selectedModel)
                }
                ForEach(groups.chat, id: \.self) { Text($0).tag($0) }
                if !groups.chat.isEmpty, !groups.other.isEmpty {
                    Divider()
                }
                ForEach(groups.other, id: \.self) { Text($0).tag($0) }
            }
            .pickerStyle(.menu)
            .accessibilityIdentifier("settings.localModel.model")
            if !selectedModel.isEmpty && !server.models.contains(selectedModel) {
                Text("This model is no longer available. Choose another model.")
                    .font(.caption).foregroundStyle(Color.warn)
            }
            if !selectedModel.isEmpty, !AdvisorModelList.isChat(selectedModel) {
                Text("This model does not write. Analysis and chat need a chat model, not an embedding or speech model.")
                    .font(.caption).foregroundStyle(Color.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            TextField("Model", text: $selectedModel, prompt: Text("model name"))
                .accessibilityIdentifier("settings.localModel.model")
        }
    }

    private var localModelSections: some View {
        let discovery = setup.advisorDiscovery
        let endpoint = AdvisorPreferences.normalizedLoopback(serverAddressDraft)
        let selectedServer = endpoint.flatMap { ep in
            discovery.servers.first { AdvisorPreferences.normalizedLoopback($0.endpoint) == ep }
        }
        let cleanModel = selectedModel.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanManagedModel = selectedManagedModel.trimmingCharacters(in: .whitespacesAndNewlines)
        let hasValidExisting = endpoint != nil && !cleanModel.isEmpty && (selectedServer?.models.isEmpty != false || selectedServer?.models.contains(cleanModel) == true)
        let chatUnapplied = advisorMode == .existing && endpoint != nil && (endpoint != AdvisorPreferences.normalizedLoopback(setup.systemAgentEndpoint) || cleanModel != setup.systemAgentModel)
        let canApplyConfig = advisorMode == .managed
            ? (!discovery.managedModels.isEmpty && analysisUnapplied)
            : (hasValidExisting && (analysisUnapplied || chatUnapplied || (!setup.advisorEnabled && !setup.systemAgentEnabled)))
        let isConfigured = setup.advisorEnabled || setup.systemAgentEnabled
        let status = localModelStanding

        return Group {
            Section {
                SettingsStatusCard(
                    symbol: status.symbol,
                    tint: status.tint,
                    headline: status.headline,
                    detail: status.detail
                )
            }

            if !isConfigured, let rec = discovery.recommended {
                Section("Recommended for this Mac") {
                    if let m = discovery.machine {
                        Text(m.summary).font(.caption).foregroundStyle(.secondary)
                    }
                    recommendationRow(rec, prominent: true)
                }
            }

            Section("Model & server") {
                Picker("Model source", selection: $advisorMode) {
                    Text("Managed local runtime").tag(SetupManager.AdvisorMode.managed)
                    Text("Use my existing server").tag(SetupManager.AdvisorMode.existing)
                }
                .pickerStyle(.menu)

                if advisorMode == .managed {
                    if discovery.managedModels.isEmpty {
                        Text("Daemon discovery unavailable — restart the app to refresh.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Picker("Model", selection: $selectedManagedModel) {
                            ForEach(discovery.managedModels, id: \.self) { Text($0).tag($0) }
                        }
                        .pickerStyle(.menu)
                    }
                    HStack(spacing: 10) {
                        Button(setup.modelRuntimeInstalling ? "Installing runtime…" : "Install private model runtime") {
                            Task { await setup.installModelRuntime() }
                        }
                        .disabled(setup.modelRuntimeInstalling)
                        if analysisUnapplied {
                            Button("Apply model") {
                                setup.setAdvisorConfig(
                                    mode: .managed,
                                    endpoint: nil,
                                    model: cleanManagedModel.isEmpty ? (discovery.managedModels.first ?? "") : cleanManagedModel
                                )
                            }
                            .disabled(discovery.managedModels.isEmpty)
                        }
                    }
                    if !setup.modelRuntimeInstallStatus.isEmpty {
                        Text(setup.modelRuntimeInstallStatus).font(.caption).foregroundStyle(.secondary)
                    }
                } else {
                    if !discovery.servers.isEmpty {
                        Picker("Server", selection: Binding(
                            get: {
                                if let ep = endpoint, discovery.servers.contains(where: { AdvisorPreferences.normalizedLoopback($0.endpoint) == ep }) {
                                    return ep
                                }
                                return Self.customServerTag
                            },
                            set: { value in
                                if value == Self.customServerTag {
                                    selectedServerID = ""
                                } else if let srv = discovery.servers.first(where: { AdvisorPreferences.normalizedLoopback($0.endpoint) == value }) {
                                    serverAddressDraft = AdvisorPreferences.displayAddress(srv.endpoint)
                                    selectedServerID = value
                                    selectedModel = AdvisorModelList.preferred(in: srv.models, keeping: selectedModel)
                                }
                            }
                        )) {
                            ForEach(discovery.servers) { srv in
                                let ep = AdvisorPreferences.normalizedLoopback(srv.endpoint) ?? srv.endpoint
                                let addr = AdvisorPreferences.displayAddress(srv.endpoint)
                                let count = srv.models.count
                                Text("\(serverKindLabel(srv.kind)) (\(addr) · \(count) model\(count == 1 ? "" : "s"))")
                                    .tag(ep)
                            }
                            Divider()
                            Text("Custom address…").tag(Self.customServerTag)
                        }
                        .pickerStyle(.menu)
                        .accessibilityIdentifier("settings.localModel.server")
                    }
                    if discovery.servers.isEmpty || selectedServer == nil {
                        TextField("Address", text: $serverAddressDraft, prompt: Text("127.0.0.1:11434"))
                            .onChange(of: serverAddressDraft) { _, value in
                                selectedServerID = AdvisorPreferences.normalizedLoopback(value) ?? ""
                            }
                            .accessibilityIdentifier("settings.localModel.address")
                        if !serverAddressDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, endpoint == nil {
                            Text("Use a loopback address on this Mac, such as 127.0.0.1:11434.")
                                .font(.caption).foregroundStyle(Color.warn)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    existingModelPicker(selectedServer)
                    HStack(spacing: 10) {
                        Button("Apply server & model") {
                            applySharedExistingConfig(endpoint: endpoint, model: cleanModel)
                        }
                        .disabled(!canApplyConfig)
                        Button("Recheck servers") { Task { await setup.refreshState() } }
                    }
                }
            }

            Section("Features") {
                Toggle(isOn: Binding(
                    get: { setup.advisorEnabled },
                    set: { enabled in
                        if enabled {
                            enableAdvisorWithCurrentSelection(managedModels: discovery.managedModels, endpoint: endpoint, model: cleanModel)
                        } else {
                            setup.setAdvisorEnabled(false)
                        }
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Automatic analysis")
                        Text("Triages flags, writes incident narratives, and evaluates guard prompts. Never changes enforcement.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .disabled(!setup.advisorEnabled && (advisorMode == .managed ? discovery.managedModels.isEmpty : !hasValidExisting))

                Toggle(isOn: Binding(
                    get: { setup.systemAgentEnabled },
                    set: { enabled in
                        if enabled, advisorMode == .existing, let endpoint {
                            setup.setSystemAgentConfig(endpoint: endpoint, model: cleanModel)
                        }
                        setup.setSystemAgentEnabled(enabled)
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Chat")
                        Text("Interactive security chat in the web console. Shell commands require your confirmation.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }

                if setup.systemAgentEnabled {
                    Button("Open Live console") { state.openDashboard(tab: "home") }
                        .disabled(state.dashboardUnavailableReason != nil)
                }

                Toggle(isOn: Binding(
                    get: { setup.systemAgentAutoReview },
                    set: { setup.setSystemAgentAutoReview($0) }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Automatic finding review")
                        Text(setup.systemAgentEnabled
                             ? "Reviews new unacknowledged findings on a schedule and saves recommendations."
                             : "Turn on Chat above to enable automatic finding review.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                .disabled(!setup.systemAgentEnabled)

                if setup.systemAgentEnabled && setup.systemAgentAutoReview {
                    Button("Open Agent review queue") { state.openDashboard(tab: "agent/queue") }
                        .disabled(state.dashboardUnavailableReason != nil)
                }

                if let note = setup.advisorNote {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
            }

            Section {
                DisclosureGroup("Finding review options", isExpanded: $reviewOptionsExpanded) {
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

                    Text("A batch waits 2 minutes after its first finding and runs at least 10 minutes apart (up to 10 findings). Repeats grouped into an existing finding do not trigger another review.")
                        .font(.caption).foregroundStyle(.secondary)
                }

                if let recs = discovery.recommendations, !recs.isEmpty, (isConfigured || recs.count > 1) {
                    DisclosureGroup("All recommended models", isExpanded: $recommendationsExpanded) {
                        if let m = discovery.machine {
                            Text(m.summary).font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(Array(recs.prefix(4))) { r in
                            recommendationRow(r, prominent: false)
                        }
                    }
                }

                DisclosureGroup("Advanced & diagnostics", isExpanded: $advisorOptionsExpanded) {
                    Text("Reviews start fresh with bounded context and read-only evidence tools. Tool calls never execute commands or change protection.")
                        .font(.caption).foregroundStyle(.secondary)
                    AdvisorOptionsView()
                    Divider()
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
    }

    private func recommendationRow(_ r: ModelRecommendationModel, prominent: Bool) -> some View {
        HStack(alignment: .firstTextBaseline) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(r.label).font(.callout.weight(r.recommended == true ? .semibold : .regular))
                    if r.recommended == true {
                        Text("Recommended").font(.caption2.weight(.semibold))
                            .padding(.horizontal, 5).padding(.vertical, 1)
                            .background(Capsule().fill(Color.brand.opacity(0.18)))
                    }
                }
                Text((r.source == "installed" ? "On your server · " : "Managed · ") + r.note)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if prominent {
                Button("Use recommended") { useRecommendation(r) }
                    .buttonStyle(.borderedProminent)
                    .disabled(r.fit == "too-big")
                    .accessibilityLabel("Use \(r.label) for local model")
                    .accessibilityIdentifier("settings.localModel.useRecommended")
            } else {
                Button("Use") { useRecommendation(r) }
                    .disabled(r.fit == "too-big")
                    .accessibilityLabel("Use \(r.label) for local model")
            }
        }
    }

    private func applySharedExistingConfig(endpoint: String?, model: String) {
        guard let endpoint else { return }
        setup.setSystemAgentConfig(endpoint: endpoint, model: model)
        if setup.advisorEnabled {
            setup.setAdvisorConfig(mode: .existing, endpoint: endpoint, model: model)
        }
    }

    private func enableAdvisorWithCurrentSelection(managedModels: [String], endpoint: String?, model: String) {
        switch advisorMode {
        case .managed:
            let selected = selectedManagedModel.trimmingCharacters(in: .whitespacesAndNewlines)
            setup.setAdvisorConfig(mode: .managed, endpoint: nil, model: selected.isEmpty ? (managedModels.first ?? "") : selected)
        case .existing:
            if let endpoint {
                setup.setAdvisorConfig(mode: .existing, endpoint: endpoint, model: model)
            } else {
                setup.setAdvisorEnabled(true)
            }
        }
    }
}
