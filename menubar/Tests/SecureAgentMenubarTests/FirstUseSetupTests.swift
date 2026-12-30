import AppKit
import ServiceManagement
import SwiftUI
import XCTest
@testable import SecureAgentMenubar

final class FirstUseSetupTests: XCTestCase {
    @MainActor
    func testClaudeMarketplaceUserPluginAvoidsDuplicateRegistration() throws {
        let fm = FileManager.default
        let home = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? fm.removeItem(at: home) }
        let claude = home.appendingPathComponent(".claude")
        let cache = claude.appendingPathComponent("plugins/cache/cavi-ai/secure-agent/1.0")
        func write(_ object: Any, _ path: URL) throws {
            try fm.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
            try JSONSerialization.data(withJSONObject: object, options: [.fragmentsAllowed]).write(to: path)
        }
        let settings = claude.appendingPathComponent("settings.json")
        try write(["enabledPlugins": ["secure-agent@cavi-ai": true]], settings)
        let original = try Data(contentsOf: settings)
        try write(["version": 2, "plugins": ["secure-agent@cavi-ai": [["scope": "user", "installPath": cache.path]]]], claude.appendingPathComponent("plugins/installed_plugins.json"))
        try write(["name": "secure-agent"], cache.appendingPathComponent(".claude-plugin/plugin.json"))
        let group: [String: Any] = ["matcher": "*", "hooks": [["type": "command", "command": "python3 \"${CLAUDE_PLUGIN_ROOT}/hooks/secret_guard.py\""]]]
        try write(["hooks": ["PreToolUse": [group], "PostToolUse": [group]]], cache.appendingPathComponent("hooks/hooks.json"))
        for name in ["secret_guard.py", "activity_log.py", "injection_scan.py", "guard-rules.json"] { try write("asset", cache.appendingPathComponent("hooks/" + name)) }
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        let splitHeader = "#!/usr/bin/env python3\n# secure-agent-hook: secret_guard\n# secure-agent-hook-dependency: guard_rules.py\n"
        try Data(splitHeader.utf8).write(to: cache.appendingPathComponent("hooks/secret_guard.py"))
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write("asset", cache.appendingPathComponent("hooks/guard_rules.py"))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        let multiHeader = splitHeader + "# secure-agent-hook-dependency: daemon_client.py\n"
        try Data(multiHeader.utf8).write(to: cache.appendingPathComponent("hooks/secret_guard.py"))
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write("asset", cache.appendingPathComponent("hooks/daemon_client.py"))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        func match(_ matcher: String) -> [String: Any] { ["matcher": matcher, "hooks": group["hooks"]!] }
        try write(["hooks": ["PreToolUse": [match("Bash"), match("Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit")], "PostToolUse": [match(".*")]]], cache.appendingPathComponent("hooks/hooks.json"))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write(["hooks": ["PreToolUse": [group], "PostToolUse": [group]]], cache.appendingPathComponent("hooks/hooks.json"))
        try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: "/unused", home: home.path)
        XCTAssertEqual(try Data(contentsOf: settings), original)
        XCTAssertFalse(fm.fileExists(atPath: claude.appendingPathComponent("hooks").path))
        for events in [["PreToolUse"], ["PostToolUse"], ["PreToolUse", "PostToolUse"]] {
            var native: [String: Any] = [:]
            for event in events { native[event] = [["hooks": [["command": HookRegistry.selectedHookCommand(harness: "claude", home: home.path)]]]] }
            try write(["enabledPlugins": ["secure-agent@cavi-ai": true], "hooks": native], settings)
            XCTAssertTrue(HookRegistry.Claude.nativeRoutePresent(home: home.path))
            XCTAssertThrowsError(try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: "/unused", home: home.path))
        }
        try original.write(to: settings)
        let registry = claude.appendingPathComponent("plugins/installed_plugins.json")
        try write(["version": 2, "plugins": ["secure-agent@cavi-ai": [["scope": "user", "installPath": home.path]]]], registry)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write(["version": 1], registry)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write(["version": 2, "plugins": ["secure-agent@cavi-ai": [["scope": "user", "installPath": cache.path]]]], registry)
        try write(["enabledPlugins": ["secure-agent@cavi-ai": false]], settings)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try write(["enabledPlugins": ["secure-agent@cavi-ai": true], "disableAllHooks": true], settings)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try original.write(to: settings)
        try fm.removeItem(at: cache.appendingPathComponent("hooks/secret_guard.py"))
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        XCTAssertThrowsError(try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: "/unused", home: home.path))
        XCTAssertEqual(try Data(contentsOf: settings), original)
    }

    @MainActor
    func testExplicitHarnessSurvivesAutomaticSuggestionAndReopening() {
        for harness in ["codex", "grok-build", "openclaw", "hermes", "opencode", "antigravity"] {
            let flow = FirstUseSetupFlow(selectedHarness: harness)
            flow.applySuggestedHarness("claude")
            XCTAssertEqual(flow.selectedHarness, harness)
            flow.beginSetup(for: harness)
            XCTAssertEqual(flow.stage, .enable)
            XCTAssertEqual(flow.selectedHarness, harness)
        }
        let automatic = FirstUseSetupFlow()
        automatic.applySuggestedHarness("openclaw")
        XCTAssertEqual(automatic.selectedHarness, "openclaw")
        automatic.selectHarness("codex")
        automatic.applySuggestedHarness("claude")
        XCTAssertEqual(automatic.selectedHarness, "codex")
    }
    func testSelectedInstallationLeavesOtherHarnessesAndUserHooksUntouched() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("bundled")
        let home = root.appendingPathComponent("home with spaces")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: home.appendingPathComponent(".claude"), withIntermediateDirectories: true)
        try "inert fixture".write(to: source.appendingPathComponent("secret_guard.py"), atomically: true, encoding: .utf8)
        for name in ["guard_rules.py", "daemon_client.py", "capability_policy.py", "instruction_scanner.py", "activity_log.py", "injection_scan.py", "guard-rules.json"] {
            try "inert fixture".write(to: source.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
        try #"{"env":{"KEEP":"fixture"},"hooks":{"PreToolUse":[{"hooks":[{"command":"user-hook"}]}]}}"#
            .write(to: home.appendingPathComponent(".claude/settings.json"), atomically: true, encoding: .utf8)
        try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: source.path, home: home.path)
        XCTAssertTrue(FileManager.default.fileExists(atPath: home.appendingPathComponent(".claude/hooks/secret_guard.py").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appendingPathComponent(".grok").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: home.appendingPathComponent(".config/opencode").path))
        let settings = try String(contentsOf: home.appendingPathComponent(".claude/settings.json"), encoding: .utf8)
        XCTAssertTrue(settings.contains("user-hook"))
        XCTAssertTrue(settings.contains("KEEP"))
        XCTAssertTrue(HookRegistry.Claude.registered(at: home.appendingPathComponent(".claude/settings.json").path))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        let backup = home.appendingPathComponent(".claude/settings.json.bak-secure-agent")
        let original = try Data(contentsOf: backup)
        try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: source.path, home: home.path)
        XCTAssertEqual(try Data(contentsOf: backup), original, "Repeated install must preserve the original user settings backup")
        try FileManager.default.removeItem(at: home.appendingPathComponent(".claude/hooks/activity_log.py"))
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path))
        try HookRegistry.installSelectedHooks(harness: "grok-build", bundledDir: source.path, home: home.path)
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "grok-build", home: home.path))
        XCTAssertThrowsError(try HookRegistry.installSelectedHooks(harness: "buzz", bundledDir: source.path, home: home.path))
    }

    func testUnquotedClaudeCommandCountsOnlyForAPlainHomePath() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        for (name, counts) in [("plain", true), ("home with spaces", false)] {
            let home = root.appendingPathComponent(name)
            let hooks = home.appendingPathComponent(".claude/hooks")
            try FileManager.default.createDirectory(at: hooks, withIntermediateDirectories: true)
            for file in ["secret_guard.py", "guard_rules.py", "daemon_client.py", "capability_policy.py", "instruction_scanner.py", "activity_log.py", "injection_scan.py", "guard-rules.json"] {
                try "inert fixture".write(to: hooks.appendingPathComponent(file), atomically: true, encoding: .utf8)
            }
            try HookRegistry.Claude.register(at: home.appendingPathComponent(".claude/settings.json").path,
                                             command: "python3 \(home.path)/.claude/hooks/secret_guard.py")
            XCTAssertEqual(HookRegistry.selectedHooksInstalled(harness: "claude", home: home.path), counts, name)
        }
    }

    func testUnrelatedOrDisabledHookRegistrationCannotCountAsSelectedInstallation() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let dir = root.appendingPathComponent(".claude/hooks")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        for name in ["secret_guard.py", "guard_rules.py", "daemon_client.py", "capability_policy.py", "instruction_scanner.py", "activity_log.py", "injection_scan.py", "guard-rules.json"] {
            try "inert fixture".write(to: dir.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }
        let settings = root.appendingPathComponent(".claude/settings.json")
        let unrelated = "python3 /unrelated/.claude/hooks/secret_guard.py"
        try HookRegistry.Claude.register(at: settings.path, command: unrelated)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: root.path))
        try HookRegistry.Claude.register(at: settings.path, command: HookRegistry.selectedHookCommand(harness: "claude", home: root.path))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "claude", home: root.path))
        var data = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: settings)) as? [String: Any])
        data["disableAllHooks"] = true
        try JSONSerialization.data(withJSONObject: data).write(to: settings)
        XCTAssertFalse(HookRegistry.selectedHooksInstalled(harness: "claude", home: root.path))
    }

    func testInvalidRegistrationDoesNotReplaceInstalledScripts() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("bundled")
        let home = root.appendingPathComponent("home")
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: home.appendingPathComponent(".claude/hooks"), withIntermediateDirectories: true)
        try "new fixture".write(to: source.appendingPathComponent("secret_guard.py"), atomically: true, encoding: .utf8)
        try "old fixture".write(to: home.appendingPathComponent(".claude/hooks/secret_guard.py"), atomically: true, encoding: .utf8)
        let settings = home.appendingPathComponent(".claude/settings.json")
        for invalid in ["invalid JSON", #"{"hooks":"user data"}"#, #"{"hooks":{"PreToolUse":"user data"}}"#,
                        #"{"hooks":{"PreToolUse":[{"hooks":"user data"}]}}"#, #"{"disableAllHooks":true}"#] {
            try invalid.write(to: settings, atomically: true, encoding: .utf8)
            XCTAssertThrowsError(try HookRegistry.installSelectedHooks(harness: "claude", bundledDir: source.path, home: home.path))
            XCTAssertEqual(try String(contentsOf: home.appendingPathComponent(".claude/hooks/secret_guard.py"), encoding: .utf8), "old fixture")
            XCTAssertEqual(try String(contentsOf: settings, encoding: .utf8), invalid)
        }
    }

    func testResultCannotUseAnotherHarnessOrUnavailableStatusAsProof() {
        let receipt = CoverageProbeReceiptModel(harness: "grok-build", hookPath: "/fixture/grok-build", checkedAt: "fixture", state: "passed", detail: "fixture receipt")
        var state = FirstUseSetupState(daemonAvailable: true, installedHarnesses: ["claude"], probes: [receipt])
        XCTAssertEqual(state.result(for: "claude").title, "Hooks configured")
        state.probes = [CoverageProbeReceiptModel(harness: "claude", hookPath: "/fixture/claude", checkedAt: "fixture", state: "passed", detail: "Manual check only")]
        XCTAssertEqual(state.result(for: "claude").title, "Installed hook check passed")
        state.daemonAvailable = false
        XCTAssertEqual(state.result(for: "claude").title, "Monitor status unavailable")
        state.daemonAvailable = true
        state.installedHarnesses = []
        XCTAssertEqual(state.result(for: "claude").title, "Hooks not installed")
        XCTAssertEqual(state.result(for: "buzz").title, "Observation path selected")
    }

    func testChangedAndExpiredReceiptsRequireAnotherCheck() {
        for value in ["changed", "expired", "failed", "unknown-future-state"] {
            let state = FirstUseSetupState(daemonAvailable: true, installedHarnesses: ["claude"], probes: [CoverageProbeReceiptModel(harness: "claude", hookPath: "/fixture", checkedAt: "fixture", state: value, detail: "Check again")])
            XCTAssertFalse(state.result(for: "claude").passed)
            XCTAssertNotEqual(state.result(for: "claude").title, "Installed hook check passed")
        }
    }

    func testSessionHandoffRequiresCurrentSelectedHarnessAndDurableIdentity() throws {
        func row(_ id: String?, _ harness: String = "claude") -> SessionCoverageModel {
            let path = CoveragePathModel(supported: true, state: "not-observed", lastSeen: nil, detail: "No activity observed yet")
            return SessionCoverageModel(sessionID: id, harness: harness, workspace: "/workspace/api", rootPID: 123,
                identityBasis: "process-tree", guardPath: path, trace: path, payload: path)
        }
        let first = row("first"), second = row("second"), foreign = row("foreign", "grok-build"), unresolved = row(nil)
        var state = FirstUseSetupState(daemonAvailable: true, sessions: [first, second, foreign, unresolved])
        XCTAssertEqual(state.sessionDestination(for: first, harness: "claude"), .session("first"))
        XCTAssertEqual(state.sessionDestination(for: second, harness: "claude"), .session("second"))
        XCTAssertNil(state.sessionDestination(for: foreign, harness: "claude"))
        XCTAssertNil(state.sessionDestination(for: unresolved, harness: "claude"))
        XCTAssertNil(state.sessionDestination(for: row(" "), harness: "claude"))
        XCTAssertNil(state.sessionDestination(for: row("missing"), harness: "claude"))
        state.sessionsTruncated = true
        XCTAssertEqual(state.sessionDestination(for: first, harness: "claude"), .session("first"), "A partial list does not erase this observed session's identity")
        state.sessionsUnavailable = true
        XCTAssertNil(state.sessionDestination(for: first, harness: "claude"))
        state.sessionsUnavailable = false
        state.daemonAvailable = false
        XCTAssertNil(state.sessionDestination(for: first, harness: "claude"))
        state.daemonAvailable = true
        state.sessions = [second]
        XCTAssertNil(state.sessionDestination(for: first, harness: "claude"), "A removed session cannot be selected from a stale setup row")
    }

    @MainActor func testFirstUseDefersOptionalTelemetryUntilExplicitEnable() throws {
        let defaults = try XCTUnwrap(UserDefaults(suiteName: "FirstUseSetupTests.\(UUID().uuidString)"))
        let service = FakeESService()
        var panes: [ESSettingsPane] = []
        let setup = SetupManager(esService: service, defaults: defaults, plistPresent: { true },
                                 openPane: { panes.append($0) }, appURL: URL(fileURLWithPath: AppIdentity.installedAppPath),
                                 deferAutomaticTelemetry: true)
        setup.refreshESState()
        XCTAssertEqual(service.registerCount, 0)
        XCTAssertTrue(panes.isEmpty)
        try setup.installESCollector()
        XCTAssertEqual(service.registerCount, 1)
        XCTAssertFalse(defaults.bool(forKey: SetupManager.firstUseTelemetryConsentKey))
    }

    func testHookSetupStandingIsObviousForInstalledHarnesses() {
        var state = FirstUseSetupState()
        XCTAssertEqual(state.hookSetupStatus(for: "claude"), .notInstalled)
        XCTAssertEqual(state.hookSetupStatus(for: "claude").headline, "Not set up")
        XCTAssertNil(state.hookSetupStatus(for: "claude").guidance(for: "claude"))

        state.installedHarnesses = ["claude", "codex", "openclaw"]
        XCTAssertEqual(state.hookSetupStatus(for: "claude").headline, "Hooks configured")
        state.daemonAvailable = true
        state.probes = [CoverageProbeReceiptModel(harness: "claude", hookPath: "/fixture", checkedAt: "fixture", state: "failed", detail: "failed")]
        XCTAssertEqual(state.hookSetupStatus(for: "claude").headline, "Hooks configured")
        state.probes = [CoverageProbeReceiptModel(harness: "claude", hookPath: "/fixture", checkedAt: "fixture", state: "passed", detail: "passed")]
        XCTAssertEqual(state.hookSetupStatus(for: "claude"), .ready)
        XCTAssertEqual(state.hookSetupStatus(for: "grok-build"), .notInstalled)
        XCTAssertEqual(state.hookSetupStatus(for: "codex"), .needsActivation)
        XCTAssertEqual(state.hookSetupStatus(for: "codex").guidance(for: "codex"),
                       FirstUseSetupState.activationGuidance("codex"))
        XCTAssertEqual(state.hookSetupStatus(for: "openclaw"), .pluginInstalled)
        XCTAssertEqual(state.hookSetupStatus(for: "openclaw").guidance(for: "openclaw"),
                       FirstUseSetupState.activationGuidance("openclaw"))
        XCTAssertNil(HookSetupStanding.ready.guidance(for: "claude"))
    }
}
