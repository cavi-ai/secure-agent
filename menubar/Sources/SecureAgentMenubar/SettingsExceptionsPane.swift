import SwiftUI

extension SettingsView {
    // MARK: Exceptions — everything the operator has granted, each revocable

    var exceptionsPane: some View {
        Form {
            if let err = exceptionsError {
                Section {
                    Label(err, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Color.bad)
                        .font(.callout)
                    Button("Retry") {
                        loadMutes()
                        loadPathAllows()
                    }
                }
            }
            Section {
                SettingsStatusCard(
                    symbol: "eye.slash",
                    tint: .warn,
                    headline: mutes.isEmpty ? "Nothing muted"
                        : "\(mutes.count) muted rule and host pair\(mutes.count == 1 ? "" : "s")",
                    detail: mutes.isEmpty
                        ? "“Dismiss this flag class” on a critical alert mutes its rule and host."
                        : "New flags for a muted pair are counted, not shown. Unmute one to see them again."
                )
            }
            ForEach(Self.muteGroups(mutes), id: \.rule) { group in
                Section {
                    ForEach(group.rows.map { (id: "\($0.rule)\0\($0.host)\0\($0.agent ?? "")", mute: $0) }, id: \.id) { row in
                        let m = row.mute
                        HStack(spacing: 10) {
                            SettingsRowIcon(symbol: m.host == "*" ? "globe" : "network")
                            VStack(alignment: .leading, spacing: 2) {
                                Text(m.host == "*" ? "All hosts" : m.host)
                                    .font(m.host == "*" ? .body : .body.monospaced())
                                    .lineLimit(1).truncationMode(.middle)
                                Text(m.agent ?? "All agents")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button("Unmute") {
                                Task {
                                    do {
                                        try await state.uiClient.muteRemove(rule: m.rule, host: m.host, agent: m.agent)
                                        await MainActor.run { exceptionsError = nil }
                                        loadMutes()
                                    } catch {
                                        await MainActor.run { exceptionsError = error.localizedDescription }
                                    }
                                }
                            }
                            .controlSize(.small)
                            .accessibilityLabel("Unmute \(group.title) for \(m.host == "*" ? "all hosts" : m.host)")
                        }
                    }
                } header: {
                    Text(group.title)
                }
            }
            Section {
                if pathAllows.isEmpty {
                    SettingsEmptyRow(symbol: "doc", title: "No allowed files",
                                     detail: "“Always allow this file” on an incident adds one.")
                }
                ForEach(pathAllows) { g in
                    HStack(spacing: 10) {
                        SettingsRowIcon(symbol: "doc")
                        VStack(alignment: .leading, spacing: 2) {
                            Text((g.path as NSString).lastPathComponent)
                                .font(.body.monospaced())
                                .lineLimit(1)
                                .help(g.path)
                            Text("\(g.agent) · \(GuardRuleCatalog.title(for: g.ruleID))")
                                .font(.caption).foregroundStyle(.secondary)
                                .help("Rule ID: \(g.ruleID)")
                        }
                        Spacer()
                        Button("Revoke") {
                            revokeGuardPathAllow(agent: g.agent, ruleID: g.ruleID, path: g.path)
                        }
                        .controlSize(.small)
                        .accessibilityLabel("Revoke \(g.path)")
                    }
                }
            } header: {
                Text("Allowed files")
            } footer: {
                Text("An agent opens these exact files without a prompt. Revoking one brings the prompt back.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
    }

    // MARK: Guard

    typealias Mute = (rule: String, host: String, agent: String?, title: String?)

    /// Mutes grouped by rule, in rule order, each group titled once.
    static func muteGroups(_ mutes: [Mute]) -> [(rule: String, title: String, rows: [Mute])] {
        var groups: [(rule: String, title: String, rows: [Mute])] = []
        for m in mutes {
            if let i = groups.firstIndex(where: { $0.rule == m.rule }) {
                groups[i].rows.append(m)
            } else {
                groups.append((m.rule, m.title ?? m.rule, [m]))
            }
        }
        return groups
    }

    func loadMutes() {
        Task {
            do {
                let rows = try await state.uiClient.fetchMutes()
                await MainActor.run {
                    exceptionsError = nil
                    mutes = rows.sorted { ($0.rule, $0.host, $0.agent ?? "") < ($1.rule, $1.host, $1.agent ?? "") }
                }
            } catch {
                await MainActor.run { exceptionsError = error.localizedDescription }
            }
        }
    }

    func loadPathAllows() {
        Task {
            do {
                let rows = try await state.uiClient.fetchGuardPathAllows()
                await MainActor.run {
                    exceptionsError = nil
                    pathAllows = rows
                }
            } catch {
                await MainActor.run { exceptionsError = error.localizedDescription }
            }
        }
    }

    private func revokeGuardPathAllow(agent: String, ruleID: String, path: String) {
        Task {
            do {
                try await state.uiClient.deleteGuardPathAllow(agent: agent, ruleID: ruleID, path: path)
                await MainActor.run { exceptionsError = nil }
            } catch {
                await MainActor.run { exceptionsError = error.localizedDescription }
            }
            loadPathAllows()
            state.refresh()
        }
    }
}
