import AppKit
import Darwin
import Foundation
import ServiceManagement

extension SetupManager {
    // MARK: - Full Disk Access

    public func openFullDiskAccessSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
    }

    /// Reveal the daemon binary in Finder so the user can DRAG it into the
    /// Full Disk Access list — macOS offers no API to add the app ourselves,
    /// and "click + and navigate to a hidden Helpers path" is where users
    /// give up. Drag-and-drop into the FDA list works.
    public func revealDaemonInFinder() {
        guard let path = bundledDaemonPath else { return }
        NSWorkspace.shared.selectFile(path, inFileViewerRootedAtPath: "")
    }

    // MARK: - Uninstall

    /// The single uninstall confirmation, shared by the right-click menu and
    /// Settings — one copy, one button order, one place to evolve.
    /// Returns true when the user confirmed.
    @discardableResult
    public func confirmUninstall() -> Bool {
        let alert = NSAlert()
        alert.messageText = "Uninstall Secure Agent?"
        alert.informativeText = "This stops the background daemon, removes harness hooks, the login item, and the CLI symlink. The app itself and your logs/config are left in place."
        alert.alertStyle = .warning
        alert.addButton(withTitle: "Uninstall")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return false }
        do {
            try uninstallAll()
        } catch {
            report(error)
        }
        Task { await refreshState() }
        return true
    }

    /// Unregisters every harness's hooks before removing their scripts, then
    /// stops the daemon. One failing step does not stop the others; a
    /// harness whose registration could not be removed keeps its scripts,
    /// since a registered hook whose script is gone blocks the harness.
    public func uninstallAll() throws {
        lastError = nil
        var failures: [String] = []
        func step(_ name: String, _ body: () throws -> Void) -> Bool {
            do { try body(); return true } catch {
                failures.append("\(name): \(error.localizedDescription)")
                return false
            }
        }
        // The legacy OpenCode hook directory has no registration left.
        var cleared: Set<String> = [home + "/.config/opencode/hooks"]
        func unregister(_ harness: String, _ body: () throws -> Void) {
            if step(harness, body) { cleared.insert(HookRegistry.hookDirectory(harness: harness, home: home)) }
        }
        unregister("claude") { try unregisterClaudeHooks() }
        _ = step("grok-build") { try uninstallGrokBuildHooks() }
        unregister("cursor") {
            let legacyPath = home + "/.cursor/hooks.json"
            let legacyCmd = HookRegistry.selectedHookCommand(harness: "cursor", home: home)
            if fm.fileExists(atPath: legacyPath) {
                try HookRegistry.Cursor.unregister(at: legacyPath, command: legacyCmd)
            }
        }
        unregister("codex") { try HookRegistry.Codex.unregister(at: home + "/.codex/hooks.json", command: HookRegistry.selectedHookCommand(harness: "codex", home: home)) }
        unregister("antigravity") {
            try HookRegistry.Antigravity.unregister(at: home + "/.gemini/config/hooks.json",
                command: HookRegistry.selectedHookCommand(harness: "antigravity", home: home),
                legacyCommand: HookRegistry.legacyAntigravityCommand(home: home))
            cleared.insert(home + "/.gemini/secure-agent/hooks")
        }
        for harness in ["hermes", "opencode"] {
            _ = step(harness) { try HookRegistry.uninstallAdditionalPlugin(harness: harness, home: home) }
        }
        if HookRegistry.selectedHooksInstalled(harness: "openclaw", home: home) {
            // OpenClaw keeps its entry in its own config, so the disabled
            // plugin's files stay; its plugin manager owns full removal.
            _ = step("openclaw") {
                guard Self.run(["/usr/bin/env"] + openClawArguments(["plugins", "disable", "secure-agent"]), timeout: 10) == 0 else {
                    throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "Disable the Secure Agent plugin in OpenClaw, then uninstall again."])
                }
            }
        }
        for target in hookDirectories() where cleared.contains(target) {
            removeUninstalledHookFiles(in: target)
        }
        _ = step("agent launchers") { try AgentLauncher.removeManagedFiles(home: home) }
        withdrawClaudeRouting()
        prefs.removeObject(forKey: Self.routeClaudeCodeKey)
        try? fm.removeItem(atPath: "\(home)/.local/bin/secure-agent")

        // Stop the child daemon this app is running.
        DaemonSupervisor.shared.stop()
        // Unregister the in-bundle ES collector daemon (best-effort: a
        // collector that was never registered has nothing to remove).
        try? uninstallESCollector()
        // Tear down any legacy LaunchAgent from an older install.
        let uid = getuid()
        Self.run(["/bin/launchctl", "bootout", "gui/\(uid)/\(Self.daemonLabel)"])
        _ = step("legacy launch agent") {
            if fm.fileExists(atPath: daemonPlistPath) { try fm.removeItem(atPath: daemonPlistPath) }
        }
        if SMAppService.mainApp.status == .enabled {
            try? SMAppService.mainApp.unregister()
        }
        if !failures.isEmpty {
            throw NSError(domain: "SetupManager", code: 6, userInfo: [NSLocalizedDescriptionKey:
                "Uninstall finished, except: " + failures.joined(separator: "; ")])
        }
    }

    func uninstallGrokBuildHooks() throws {
        let command = HookRegistry.selectedHookCommand(harness: "grok-build", home: home)
        try HookRegistry.GrokBuild.unregister(at: HookRegistry.GrokBuild.hooksPath(home: home), command: command)
        try HookRegistry.GrokBuild.unregister(at: home + "/.grok/hooks.json", command: command)
        removeUninstalledHookFiles(in: HookRegistry.hookDirectory(harness: "grok-build", home: home))
    }

    private func removeUninstalledHookFiles(in target: String) {
        for hook in ["secret_guard.py", "guard_rules.py", "daemon_client.py", "capability_policy.py", "instruction_scanner.py", "injection_scan.py", "activity_log.py", "harness_guard.py", "guard-rules.json"] {
            try? fm.removeItem(atPath: "\(target)/\(hook)")
        }
    }
}
