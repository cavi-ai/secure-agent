import SwiftUI

/// Traffic routing and payload inspection per agent.
/// Guard hook installation lives in Providers.
@MainActor
struct HarnessTrafficSetupSection: View {
    @ObservedObject var setup: SetupManager
    @Binding var harness: String
    var onSetup: (String) -> Void

    var body: some View {
        Section("Agent") {
            Picker("Configure", selection: $harness) {
                ForEach(SetupManager.knownAgents, id: \.name) { agent in
                    Text(OnboardingView.title(agent.name)).tag(agent.name)
                }
            }
            .accessibilityIdentifier("settings.traffic.harness")
        }
        if harness == "claude" {
            claudeRouting
        } else {
            directSetup
        }
        if FirstUseSetupState.supportsHook(harness) {
            hookStatusNotice
        }
    }

    private var hookStatusNotice: some View {
        let standing = setup.firstUseState.hookSetupStatus(for: harness)
        return Section("Guard hooks") {
            HStack(spacing: 10) {
                Image(systemName: standing.symbol)
                    .foregroundStyle(standingTint(standing))
                VStack(alignment: .leading, spacing: 2) {
                    Text(standing.headline).font(.subheadline.weight(.medium))
                    if let guidance = standing.guidance(for: harness) {
                        Text(guidance)
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                Button("Manage in Providers…") {
                    SettingsWindowController.shared.show(tab: .providers)
                }
                .controlSize(.small)
            }
        }
    }

    private var claudeRouting: some View {
        Section("Claude Code traffic inspection") {
            Toggle("Route Claude Code through Secure Agent", isOn: Binding(
                get: { setup.claudeRoutingApplied },
                set: { on in Task { await setup.setClaudeRouting(on) } }
            ))
            .disabled(setup.claudeRoutingChanging)
            .accessibilityIdentifier("settings.traffic.claude-routing")
            Text("Close Claude before changing routing. Anthropic API requests are inspected; other connections pass through unopened.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var directSetup: some View {
        Section("\(OnboardingView.title(harness)) traffic routing") {
            Button(setup.agentSetupRunning == harness ? "Setting Up…" : "Set Up & Open") {
                Task { await setup.setUpAndOpen(harness) }
            }
            .disabled(setup.agentSetupRunning != nil || setup.hookSetupRunning)
            .accessibilityIdentifier("settings.traffic.setup")
            if let status = setup.agentSetupStatus[harness] { Text(status).foregroundStyle(.secondary) }
            Text("Launch here for tunnel routing; payloads are not inspected. Running apps restart.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func standingTint(_ standing: HookSetupStanding) -> Color {
        switch standing {
        case .notInstalled, .configured: return .secondary
        case .ready: return .ok
        case .needsActivation, .pluginInstalled: return .warn
        }
    }
}
