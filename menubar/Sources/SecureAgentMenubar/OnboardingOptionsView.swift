import SwiftUI

/// Optional capabilities remain reachable after the selected path's result
/// by linking directly to each feature's canonical Settings pane.
@MainActor
struct OnboardingOptionsView: View {
    @ObservedObject var setup: SetupManager

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            GroupBox("Secret Registry") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Register your real secrets so the firewall catches them leaking with near-zero false positives. Values are fingerprinted (HMAC) and never stored.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Button("Scan & Register My Secrets") { Task { await setup.registerSecrets() } }
                    if setup.didRegisterSecrets {
                        if setup.registeredSecrets.isEmpty {
                            Text("No secrets found in the configured locations. Add secret paths in your configuration, then rescan.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .help("Configured under firewall.registry.ingest_sources in config.yaml")
                        } else {
                            Text("Watching \(setup.registeredSecrets.count) secret\(setup.registeredSecrets.count == 1 ? "" : "s"):")
                                .font(.caption)
                            ForEach(setup.registeredSecrets, id: \.self) { label in
                                Text("• \(label)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 4)
            }

            GroupBox("Guard Your Secrets") {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Turn on the interactive guard for SSH keys, cloud credentials, the keychain, and your harness config. When an agent reaches for one, you get a native Allow / Deny prompt.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 10) {
                        Button("Guard My Secrets") { setup.enableGuardClassics() }
                            .disabled(setup.didGuardClassics)
                        Button("Open File Guard…") { SettingsWindowController.shared.show(tab: .fileGuard) }
                    }
                    if setup.didGuardClassics {
                        Text("Guarding SSH keys, cloud credentials, keychain, and harness config — you'll be prompted on first access.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 4)
            }

            GroupBox("More in Settings") {
                VStack(alignment: .leading, spacing: 8) {
                    settingsLinkRow(
                        title: "File telemetry & Doctor",
                        detail: setup.esStage.title,
                        button: "Telemetry…",
                        tab: .telemetry
                    )
                    Divider()
                    settingsLinkRow(
                        title: "Additional agent hooks",
                        detail: "Install or update hooks for other agents on this Mac.",
                        button: "Providers…",
                        tab: .providers
                    )
                    Divider()
                    settingsLinkRow(
                        title: "Traffic routing",
                        detail: "Inspect outbound API requests or launch agents through the tunnel.",
                        button: "Traffic…",
                        tab: .traffic
                    )
                    Divider()
                    settingsLinkRow(
                        title: "Local model",
                        detail: setup.advisorEnabled || setup.systemAgentEnabled
                            ? "Configured for on-device analysis and chat."
                            : "Set up an on-device model for incident analysis, review, and chat.",
                        button: "Local model…",
                        tab: .localModel
                    )
                    Divider()
                    settingsLinkRow(
                        title: "Login item & CLI tool",
                        detail: "Open at Login and command-line tool installation.",
                        button: "App…",
                        tab: .app
                    )
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.vertical, 4)
            }
        }
    }

    private func settingsLinkRow(title: String, detail: String, button: String, tab: SettingsTab) -> some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.callout.weight(.medium))
                Text(detail)
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 8)
            Button(button) { SettingsWindowController.shared.show(tab: tab) }
                .controlSize(.small)
        }
    }
}
