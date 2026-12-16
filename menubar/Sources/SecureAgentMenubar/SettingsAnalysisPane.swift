import SwiftUI

extension SettingsView {
    // MARK: Advisor

    var analysisPane: some View {
        Form {
            analysisSections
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
            }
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

    /// Point the pickers at a recommendation and write the config.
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

    private func analysisTint(_ kind: AnalysisStanding.Kind) -> Color {
        switch kind {
        case .off: return .secondary
        case .on: return .ok
        case .working: return .brand
        case .paused: return .bad
        case .notRunning, .unreported: return .warn
        }
    }

    private func serverChoice(_ srv: DiscoveredServerModel, selected: Bool) -> some View {
        serverChoiceCard(srv, selected: selected, idPrefix: "settings.analysis") {
            serverAddressDraft = AdvisorPreferences.displayAddress(srv.endpoint)
            selectedServerID = AdvisorPreferences.normalizedLoopback(srv.endpoint) ?? srv.endpoint
            selectedModel = AdvisorModelList.preferred(in: srv.models, keeping: selectedModel)
        }
    }

    func serverChoiceCard(_ srv: DiscoveredServerModel, selected: Bool, idPrefix: String, onSelect: @escaping () -> Void) -> some View {
        let name = switch srv.kind {
        case "ollama": "Ollama"
        case "mlx-agent": "mlx-agent"
        case "mlx-lm": "MLX-LM"
        default: "Local server"
        }
        let address = AdvisorPreferences.displayAddress(srv.endpoint)
        let count = srv.models.count
        return Button(action: onSelect) {
            HStack(spacing: 10) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle")
                    .foregroundStyle(selected ? Color.brand : Color.secondary)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(address).font(.body.monospaced())
                    Text("\(name) · \(count) model\(count == 1 ? "" : "s")")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer(minLength: 8)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(name), \(address), \(count) models")
        .accessibilityAddTraits(selected ? .isSelected : AccessibilityTraits())
        .accessibilityIdentifier("\(idPrefix).server.\(address)")
    }

    @ViewBuilder
    private func analysisModelPicker(_ server: DiscoveredServerModel?) -> some View {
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
            .accessibilityIdentifier("settings.analysis.model")
            if !selectedModel.isEmpty && !server.models.contains(selectedModel) {
                Text("This model is no longer available. Choose another model.")
                    .font(.caption).foregroundStyle(Color.warn)
            }
            if !selectedModel.isEmpty, !AdvisorModelList.isChat(selectedModel) {
                Text("This model does not write. Analysis needs a chat model, not an embedding or speech model.")
                    .font(.caption).foregroundStyle(Color.warn)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            TextField("Model", text: $selectedModel, prompt: Text("model name"))
                .accessibilityIdentifier("settings.analysis.model")
        }
    }

    private var analysisSections: some View {
        let discovery = setup.advisorDiscovery
        let endpoint = AdvisorPreferences.normalizedLoopback(serverAddressDraft)
        let selectedServer = discovery.servers.first { AdvisorPreferences.normalizedLoopback($0.endpoint) == endpoint }
        return Group {
            Section("Analysis model") {
                Text("Secure Agent uses a local model to analyze flags and write incident reports. Choose its model separately from chat. Analysis never changes enforcement.")
                    .font(.caption).foregroundStyle(.secondary)
                Picker("Model source", selection: $advisorMode) {
                    Text("Managed local model").tag(SetupManager.AdvisorMode.managed)
                    Text("Use my existing server").tag(SetupManager.AdvisorMode.existing)
                }
                .pickerStyle(.radioGroup)
            }

            if advisorMode == .managed {
                Section("Managed model") {
                    Button(setup.modelRuntimeInstalling ? "Installing runtime…" : "Install private model runtime") {
                        Task { await setup.installModelRuntime() }
                    }
                    .disabled(setup.modelRuntimeInstalling)
                    if !setup.modelRuntimeInstallStatus.isEmpty {
                        Text(setup.modelRuntimeInstallStatus).font(.caption).foregroundStyle(.secondary)
                    }
                    if discovery.managedModels.isEmpty {
                        Text("Daemon discovery unavailable — restart the app to refresh.")
                            .font(.caption).foregroundStyle(.secondary)
                    } else {
                        Picker("Model", selection: $selectedManagedModel) {
                            ForEach(discovery.managedModels, id: \.self) { Text($0).tag($0) }
                        }
                        .pickerStyle(.menu)
                        Text("Managed analysis uses mlx-agent over a private connection. Prepare the selected model locally before enabling analysis; this path does not download weights.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            } else {
                Section("Existing server") {
                    if discovery.servers.isEmpty {
                        Text("No server answered on the usual Ollama, mlx-agent, MLX-LM, LM Studio, or custom ports. Enter an address on this Mac, or start one and recheck.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(discovery.servers.count == 1
                             ? "This server was found on this Mac. Choose it, or edit the address to use a different one."
                             : "Choose a server found on this Mac, or edit the address.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        ForEach(discovery.servers) { srv in
                            serverChoice(srv, selected: AdvisorPreferences.normalizedLoopback(srv.endpoint) == endpoint)
                        }
                    }
                    TextField("Address", text: $serverAddressDraft, prompt: Text("127.0.0.1:11434"))
                        .onChange(of: serverAddressDraft) { _, value in
                            selectedServerID = AdvisorPreferences.normalizedLoopback(value) ?? ""
                        }
                        .accessibilityIdentifier("settings.analysis.address")
                    if !serverAddressDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, endpoint == nil {
                        Text("Use a loopback address on this Mac, such as 127.0.0.1:11434.")
                            .font(.caption).foregroundStyle(Color.warn)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    analysisModelPicker(selectedServer)
                    Button("Recheck servers") { Task { await setup.refreshState() } }
                }
            }

            Section("Automatic analysis") {
                let standing = analysisStatus
                SettingsStatusCard(symbol: standing.symbol, tint: analysisTint(standing.kind),
                                   headline: standing.headline, detail: standing.detail)
                let modelName = selectedModel.trimmingCharacters(in: .whitespacesAndNewlines)
                let canEnable = advisorMode == .managed
                    ? !discovery.managedModels.isEmpty
                    : endpoint != nil && !modelName.isEmpty && (selectedServer?.models.isEmpty != false || selectedServer?.models.contains(modelName) == true)
                Button(setup.advisorEnabled ? "Apply configuration" : "Enable automatic analysis") {
                    switch advisorMode {
                    case .managed:
                        setup.setAdvisorConfig(mode: .managed, endpoint: nil,
                                               model: selectedManagedModel.isEmpty ? (discovery.managedModels.first ?? "") : selectedManagedModel)
                    case .existing:
                        if let endpoint {
                            setup.setAdvisorConfig(mode: .existing, endpoint: endpoint, model: modelName)
                        }
                    }
                }
                .disabled(!canEnable)
                if setup.advisorEnabled {
                    Button("Disable automatic analysis") { setup.setAdvisorEnabled(false) }
                }
                if let note = setup.advisorNote {
                    Text(note).font(.caption).foregroundStyle(.secondary)
                }
            }

            Section {
                DisclosureGroup("Advisor tools and diagnostics", isExpanded: $advisorOptionsExpanded) {
                    Text("Reviews start fresh with bounded context and read-only evidence tools. Tool calls never execute commands or change protection.")
                        .font(.caption).foregroundStyle(.secondary)
                    AdvisorOptionsView()
                }
            }

            if let recs = discovery.recommendations, !recs.isEmpty {
                Section {
                    DisclosureGroup("Recommended for this Mac", isExpanded: $recommendationsExpanded) {
                        if let m = discovery.machine {
                            Text(m.summary).font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(Array(recs.prefix(4))) { r in
                            HStack(alignment: .firstTextBaseline) {
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(r.label).font(.callout.weight(r.recommended == true ? .semibold : .regular))
                                        if r.recommended == true {
                                            Text("Recommended").font(.caption2.weight(.semibold))
                                                .padding(.horizontal, 5).padding(.vertical, 1)
                                                .background(Capsule().fill(Color.accentColor.opacity(0.18)))
                                        }
                                    }
                                    Text((r.source == "installed" ? "On your server · " : "Managed · ") + r.note)
                                        .font(.caption).foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer()
                                Button("Use") { useRecommendation(r) }
                                    .disabled(r.fit == "too-big")
                                    .accessibilityLabel("Use \(r.label) for analysis")
                            }
                        }
                    }
                }
            }
        }
    }
}
