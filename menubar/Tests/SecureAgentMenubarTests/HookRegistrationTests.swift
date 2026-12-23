import XCTest
@testable import SecureAgentMenubar

/// Hook install must REGISTER with the harness, then be verifiable — the
/// audited gap was files copied into ~/.claude/hooks with no settings.json
/// entry, so Claude Code never ran the guard while the UI said "installed".
final class HookRegistrationTests: XCTestCase {
    private var dir: String!
    private var settingsPath: String!
    private let command = "python3 /tmp/x/.claude/hooks/secret_guard.py"

    override func setUp() {
        super.setUp()
        dir = NSTemporaryDirectory() + "/hook-reg-\(UUID().uuidString)"
        settingsPath = dir + "/settings.json"
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    }

    override func tearDown() {
        try? FileManager.default.removeItem(atPath: dir)
        super.tearDown()
    }

    private func readSettings() throws -> [String: Any] {
        let data = FileManager.default.contents(atPath: settingsPath)!
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    func testRegisterCreatesSettingsFromScratch() throws {
        try HookRegistry.Claude.register(at: settingsPath, command: command)
        XCTAssertTrue(HookRegistry.Claude.registered(at: settingsPath))
        let root = try readSettings()
        let hooks = root["hooks"] as? [String: Any]
        XCTAssertNotNil(hooks?["PreToolUse"])
        XCTAssertNotNil(hooks?["PostToolUse"])
    }

    func testRegisterMergesWithoutClobberingExistingSettings() throws {
        let existing = """
        {
          "model": "opus",
          "hooks": {
            "PreToolUse": [
              { "matcher": "Bash", "hooks": [ { "type": "command", "command": "my-own-hook" } ] }
            ]
          }
        }
        """
        try existing.write(toFile: settingsPath, atomically: true, encoding: .utf8)

        try HookRegistry.Claude.register(at: settingsPath, command: command)

        let root = try readSettings()
        XCTAssertEqual(root["model"] as? String, "opus", "unrelated settings must survive")
        let pre = (root["hooks"] as! [String: Any])["PreToolUse"] as! [[String: Any]]
        XCTAssertEqual(pre.count, 2, "existing hook group must survive alongside ours")
        // A backup of the pre-mutation file exists.
        XCTAssertTrue(FileManager.default.fileExists(atPath: settingsPath + ".bak-secure-agent"))
    }

    func testRegisterIsIdempotent() throws {
        try HookRegistry.Claude.register(at: settingsPath, command: command)
        try HookRegistry.Claude.register(at: settingsPath, command: command)
        let root = try readSettings()
        let pre = (root["hooks"] as! [String: Any])["PreToolUse"] as! [[String: Any]]
        XCTAssertEqual(pre.count, 1, "re-registering must not duplicate the entry")
    }

    func testRegisterRefusesCorruptSettings() throws {
        try "not json {".write(toFile: settingsPath, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try HookRegistry.Claude.register(at: settingsPath, command: command))
        // The corrupt file is untouched — never clobbered.
        let contents = try String(contentsOfFile: settingsPath, encoding: .utf8)
        XCTAssertEqual(contents, "not json {")
    }

    /// An unparsable settings file is reported, so uninstall keeps the
    /// scripts it still registers.
    func testClaudeUnregisterThrowsOnInvalidSettings() throws {
        try FileManager.default.createDirectory(atPath: (settingsPath as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        try Data("{not json".utf8).write(to: URL(fileURLWithPath: settingsPath))
        XCTAssertThrowsError(try HookRegistry.Claude.unregister(at: settingsPath))
        XCTAssertEqual(String(decoding: FileManager.default.contents(atPath: settingsPath) ?? Data(), as: UTF8.self), "{not json")
    }

    func testUnregisterRemovesOnlyOurs() throws {
        try HookRegistry.Claude.register(at: settingsPath, command: command)
        XCTAssertTrue(HookRegistry.Claude.registered(at: settingsPath))

        try HookRegistry.Claude.unregister(at: settingsPath)
        XCTAssertFalse(HookRegistry.Claude.registered(at: settingsPath))

        let root = try readSettings()
        let pre = (root["hooks"] as! [String: Any])["PreToolUse"] as! [[String: Any]]
        XCTAssertTrue(pre.isEmpty, "our group must be gone")
    }
}

/// Installed hook copies must track the bundled ones: a stale copy keeps
/// running while settings.json points at it.
final class HookRefreshTests: XCTestCase {
    private var root: String!
    private var bundled: String!
    private var installed: String!
    private let fm = FileManager.default

    override func setUp() {
        super.setUp()
        root = NSTemporaryDirectory() + "/hook-refresh-\(UUID().uuidString)"
        bundled = root + "/bundled"
        installed = root + "/installed"
        try? fm.createDirectory(atPath: bundled, withIntermediateDirectories: true)
        try? fm.createDirectory(atPath: installed, withIntermediateDirectories: true)
    }

    override func tearDown() {
        try? fm.removeItem(atPath: root)
        super.tearDown()
    }

    private func write(_ path: String, _ text: String) {
        fm.createFile(atPath: path, contents: Data(text.utf8))
    }

    private func read(_ path: String) -> String? {
        fm.contents(atPath: path).map { String(decoding: $0, as: UTF8.self) }
    }

    func testRefreshReplacesDifferingCreatesMissingAndLeavesIdentical() throws {
        write(bundled + "/secret_guard.py", "new guard")
        write(bundled + "/same.py", "same")
        write(bundled + "/added.py", "added")
        write(bundled + "/test_secret_guard.py", "tests are not installed")
        write(installed + "/secret_guard.py", "old guard")
        write(installed + "/same.py", "same")
        let past = Date(timeIntervalSince1970: 1_000_000)
        try fm.setAttributes([.modificationDate: past], ofItemAtPath: installed + "/same.py")

        let refreshed = try HookRegistry.refreshInstalledHooks(bundledDir: bundled, installedDir: installed)

        XCTAssertEqual(refreshed, ["added.py", "secret_guard.py"])
        XCTAssertEqual(read(installed + "/secret_guard.py"), "new guard")
        XCTAssertEqual(read(installed + "/added.py"), "added")
        XCTAssertEqual(read(installed + "/same.py"), "same")
        let mtime = try fm.attributesOfItem(atPath: installed + "/same.py")[.modificationDate] as? Date
        XCTAssertEqual(mtime, past, "an identical installed hook must not be rewritten")
        XCTAssertFalse(fm.fileExists(atPath: installed + "/test_secret_guard.py"))
    }

    func testRefreshNeverTouchesSettings() throws {
        write(bundled + "/secret_guard.py", "new guard")
        write(installed + "/settings.json", "{}")
        try HookRegistry.refreshInstalledHooks(bundledDir: bundled, installedDir: installed)
        XCTAssertEqual(read(installed + "/settings.json"), "{}")
    }

    /// secret_guard.py reads its rules from guard-rules.json beside it; the
    /// plugin manifest is not a hook file.
    func testRefreshInstallsDependenciesBeforeEntrypoints() throws {
        write(bundled + "/secret_guard.py", "guard")
        write(bundled + "/guard-rules.json", #"{"rules":[]}"#)
        write(bundled + "/guard_rules.py", "guard rules")
        write(bundled + "/daemon_client.py", "daemon client")
        write(bundled + "/harness_guard.py", "adapter")
        write(bundled + "/hooks.json", "{}")
        let refreshed = try HookRegistry.refreshInstalledHooks(bundledDir: bundled, installedDir: installed)
        XCTAssertEqual(refreshed, ["daemon_client.py", "guard-rules.json", "guard_rules.py", "secret_guard.py", "harness_guard.py"])
        XCTAssertFalse(fm.fileExists(atPath: installed + "/hooks.json"))
    }

    /// The shipped hooks, copied the way the app installs them, answer the
    /// app's own self-test.
    func testInstalledHooksAnswerTheSelfTest() async throws {
        let repoHooks = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("plugin/hooks").path
        try HookRegistry.refreshInstalledHooks(bundledDir: repoHooks, installedDir: installed)
        let config = root + "/.config/secure-agent"
        try fm.createDirectory(atPath: config, withIntermediateDirectories: true)
        let lease = InstanceLease()
        XCTAssertTrue(lease.acquire(at: config + "/menubar.lock"))
        defer { lease.release() }
        var env = ProcessInfo.processInfo.environment.filter {
            !$0.key.hasPrefix("SECURE_AGENT_") && !$0.key.hasPrefix("CLAUDE_") && !$0.key.hasPrefix("CURSOR_") && !$0.key.hasPrefix("GROK_")
        }
        env["HOME"] = root
        env["SECURE_AGENT_HARNESS"] = "claude"
        env["SECURE_AGENT_ACTIVITY_LOG"] = root + "/activity.jsonl"
        let failure = await HookRegistry.selfTestHook(at: installed + "/secret_guard.py", environment: env)
        XCTAssertNil(failure)
    }

    func testAllowOnlyHookCannotPassADaemonProbe() async {
        write(installed + "/secret_guard.py", "print('{\"permission\":\"allow\"}')")
        var env = ProcessInfo.processInfo.environment
        env["SECURE_AGENT_PROBE_ID"] = String(repeating: "a", count: 64)
        env["SECURE_AGENT_HARNESS"] = "claude"
        let failure = await HookRegistry.selfTestHook(at: installed + "/secret_guard.py", environment: env)
        XCTAssertNotNil(failure, "an allow response cannot prove the inert deny round trip")
    }

    func testCrashingHookCannotPassByPrintingJSON() async {
        write(installed + "/secret_guard.py", "import sys\nprint('{\"permission\":\"allow\"}')\nsys.exit(1)")
        let failure = await HookRegistry.selfTestHook(at: installed + "/secret_guard.py")
        XCTAssertNotNil(failure, "nonzero hook exit cannot be accepted as a pass")
    }
}

/// A collector build newer than the last spool write lost the Full Disk
/// Access grant, which is bound to the previous build; the grant is proven
/// again once the spool advances.
final class ESRegrantTests: XCTestCase {
    func testRegrantResolvedWhenSpoolAdvances() {
        let installed = Date(timeIntervalSince1970: 1_000)
        XCTAssertFalse(SetupManager.regrantResolved(installSpoolMtime: installed, currentSpoolMtime: installed))
        XCTAssertTrue(SetupManager.regrantResolved(installSpoolMtime: installed, currentSpoolMtime: installed.addingTimeInterval(1)))
        XCTAssertFalse(SetupManager.regrantResolved(installSpoolMtime: installed, currentSpoolMtime: nil))
        XCTAssertTrue(SetupManager.regrantResolved(installSpoolMtime: nil, currentSpoolMtime: installed))
    }
}

final class GrokBuildHookRegistrationTests: XCTestCase {
    func testDisplayNameAndGlyphAliasLegacyCursorToGrokBuild() {
        XCTAssertEqual(AgentIdentity.displayName("grok-build"), "Grok Build")
        XCTAssertEqual(AgentIdentity.displayName("grok-build-ide"), "Grok Build")
        XCTAssertEqual(AgentIdentity.displayName("cursor"), "Grok Build")
        XCTAssertEqual(AgentIdentity.displayName("cursor-ide"), "Grok Build")
    }

    func testInstallSeparatesScriptsFromGrokHooksDirAndUnregistersLegacyCursor() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("grok-install-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }
        let source = root.appendingPathComponent("bundled")
        let home = root.appendingPathComponent("home with spaces")
        try fm.createDirectory(at: source, withIntermediateDirectories: true)
        for name in ["secret_guard.py", "guard_rules.py", "daemon_client.py", "capability_policy.py",
                     "instruction_scanner.py", "activity_log.py", "injection_scan.py", "guard-rules.json"] {
            try "inert fixture".write(to: source.appendingPathComponent(name), atomically: true, encoding: .utf8)
        }

        // Seed legacy ~/.cursor/hooks.json with both a user hook and Secure Agent's legacy entry.
        let legacyPath = home.appendingPathComponent(".cursor/hooks.json").path
        let legacyCommand = HookRegistry.selectedHookCommand(harness: "cursor", home: home.path)
        try fm.createDirectory(atPath: (legacyPath as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
        let legacyJSON: [String: Any] = [
            "version": 1,
            "hooks": [
                "preToolUse": [
                    ["command": "user-cursor-hook", "matcher": "Shell"],
                    ["command": legacyCommand],
                ],
                "postToolUse": [
                    ["command": legacyCommand],
                ],
            ],
        ]
        try JSONSerialization.data(withJSONObject: legacyJSON, options: [.prettyPrinted, .sortedKeys])
            .write(to: URL(fileURLWithPath: legacyPath))

        try HookRegistry.installSelectedHooks(harness: "grok-build", bundledDir: source.path, home: home.path)

        // Scripts must live in ~/.config/secure-agent/hooks/grok-build/, never in ~/.grok/hooks/.
        let scriptDir = home.appendingPathComponent(".config/secure-agent/hooks/grok-build").path
        XCTAssertTrue(fm.fileExists(atPath: scriptDir + "/secret_guard.py"))
        XCTAssertTrue(fm.fileExists(atPath: scriptDir + "/guard-rules.json"))
        let grokHooksDir = home.appendingPathComponent(".grok/hooks").path
        XCTAssertFalse(fm.fileExists(atPath: grokHooksDir + "/guard-rules.json"))
        XCTAssertFalse(fm.fileExists(atPath: grokHooksDir + "/secret_guard.py"))
        let grokHooksEntries = try fm.contentsOfDirectory(atPath: grokHooksDir)
        XCTAssertEqual(grokHooksEntries, ["secure-agent.json"])

        // secure-agent.json must register PreToolUse (timeout 60, failClosed true) and PostToolUse (timeout 60).
        let configPath = HookRegistry.GrokBuild.hooksPath(home: home.path)
        let command = HookRegistry.selectedHookCommand(harness: "grok-build", home: home.path)
        XCTAssertTrue(HookRegistry.GrokBuild.registered(at: configPath, command: command))
        XCTAssertTrue(HookRegistry.selectedHooksInstalled(harness: "grok-build", home: home.path))
        let rootObj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: configPath))) as? [String: Any])
        let hooks = try XCTUnwrap(rootObj["hooks"] as? [String: Any])
        let preGroup = try XCTUnwrap((hooks["PreToolUse"] as? [[String: Any]])?.first)
        let preEntry = try XCTUnwrap((preGroup["hooks"] as? [[String: Any]])?.first)
        XCTAssertEqual(preEntry["type"] as? String, "command")
        XCTAssertEqual(preEntry["command"] as? String, command)
        XCTAssertEqual(preEntry["timeout"] as? Int, 60)
        XCTAssertEqual(preEntry["failClosed"] as? Bool, true)
        let postGroup = try XCTUnwrap((hooks["PostToolUse"] as? [[String: Any]])?.first)
        let postEntry = try XCTUnwrap((postGroup["hooks"] as? [[String: Any]])?.first)
        XCTAssertEqual(postEntry["type"] as? String, "command")
        XCTAssertEqual(postEntry["command"] as? String, command)
        XCTAssertEqual(postEntry["timeout"] as? Int, 60)
        XCTAssertNil(postEntry["failClosed"])

        // Legacy ~/.cursor/hooks.json must have Secure Agent removed while keeping the user hook.
        XCTAssertFalse(HookRegistry.Cursor.registered(at: legacyPath, command: legacyCommand))
        let legacyAfter = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: legacyPath))) as? [String: Any])
        let legacyHooks = try XCTUnwrap(legacyAfter["hooks"] as? [String: Any])
        let legacyPre = try XCTUnwrap(legacyHooks["preToolUse"] as? [[String: Any]])
        XCTAssertEqual(legacyPre.count, 1)
        XCTAssertEqual(legacyPre.first?["command"] as? String, "user-cursor-hook")
        XCTAssertEqual((legacyHooks["postToolUse"] as? [[String: Any]])?.count, 0)
    }

    func testGrokBuildMergePreservesExistingHooksAndIsIdempotent() throws {
        let dir = NSTemporaryDirectory() + "/grok-reg-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/secure-agent.json"
        let original = Data(#"{"extra":"keep","hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"user-hook","timeout":10}]}],"SessionStart":[{"hooks":[{"type":"command","command":"user-start"}]}]}}"#.utf8)
        try original.write(to: URL(fileURLWithPath: path))
        let command = "python3 '/tmp/home with spaces/.config/secure-agent/hooks/grok-build/secret_guard.py'"
        try HookRegistry.GrokBuild.register(at: path, command: command)
        let first = try Data(contentsOf: URL(fileURLWithPath: path))
        try HookRegistry.GrokBuild.register(at: path, command: command)
        XCTAssertEqual(first, try Data(contentsOf: URL(fileURLWithPath: path)))
        XCTAssertEqual(original, try Data(contentsOf: URL(fileURLWithPath: path + ".bak-secure-agent")))
        XCTAssertTrue(HookRegistry.GrokBuild.registered(at: path, command: command))
        let root = try JSONSerialization.jsonObject(with: first) as! [String: Any]
        XCTAssertEqual(root["extra"] as? String, "keep")
        let hooks = root["hooks"] as! [String: Any]
        XCTAssertEqual((hooks["PreToolUse"] as! [[String: Any]]).count, 2)
        XCTAssertEqual((hooks["SessionStart"] as! [[String: Any]]).count, 1)
        try HookRegistry.GrokBuild.unregister(at: path, command: command)
        XCTAssertFalse(HookRegistry.GrokBuild.registered(at: path, command: command))
        let after = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        let afterPre = (after["hooks"] as! [String: Any])["PreToolUse"] as! [[String: Any]]
        XCTAssertEqual(afterPre.count, 1)
    }

    @MainActor
    func testGrokBuildUninstallKeepsScriptsUntilBothConfigsAreCleared() throws {
        let fm = FileManager.default
        let root = fm.temporaryDirectory.appendingPathComponent("grok-uninstall-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: root) }
        let home = root.appendingPathComponent("home").path
        let grokConfig = HookRegistry.GrokBuild.hooksPath(home: home)
        let grokCmd = HookRegistry.selectedHookCommand(harness: "grok-build", home: home)
        let altGrokConfig = home + "/.grok/hooks.json"
        try HookRegistry.GrokBuild.register(at: grokConfig, command: grokCmd)
        let invalid = Data("invalid JSON".utf8)
        let altURL = URL(fileURLWithPath: altGrokConfig)
        try invalid.write(to: altURL)

        let grokDir = HookRegistry.hookDirectory(harness: "grok-build", home: home)
        try fm.createDirectory(atPath: grokDir, withIntermediateDirectories: true)
        let script = grokDir + "/secret_guard.py"
        let rules = grokDir + "/guard-rules.json"
        try Data().write(to: URL(fileURLWithPath: script))
        try Data().write(to: URL(fileURLWithPath: rules))

        let suite = "GrokBuildUninstallTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let setup = SetupManager(esService: FakeESService(), defaults: defaults, configurationHome: home,
            plistPresent: { false }, openPane: { _ in },
            appURL: root.appendingPathComponent("Secure Agent.app"),
            deferAutomaticTelemetry: true, daemonClient: StubDaemonClient())
        XCTAssertThrowsError(try setup.uninstallGrokBuildHooks())
        XCTAssertEqual(try Data(contentsOf: altURL), invalid)
        XCTAssertTrue(fm.fileExists(atPath: script))
        XCTAssertTrue(fm.fileExists(atPath: rules))
        XCTAssertFalse(HookRegistry.GrokBuild.registered(at: grokConfig, command: grokCmd))

        try fm.removeItem(at: altURL)
        try fm.createDirectory(at: altURL, withIntermediateDirectories: false)
        XCTAssertThrowsError(try setup.uninstallGrokBuildHooks())
        XCTAssertTrue(fm.fileExists(atPath: script))
        XCTAssertTrue(fm.fileExists(atPath: rules))
        try fm.removeItem(at: altURL)

        let userHook = ["command": "user-grok-hook"]
        let managedHook = ["command": grokCmd]
        let config: [String: Any] = ["hooks": [
            "PreToolUse": [["matcher": "Shell", "hooks": [managedHook, userHook]]],
            "preToolUse": [managedHook, userHook],
        ]]
        try JSONSerialization.data(withJSONObject: config).write(to: altURL)
        try setup.uninstallGrokBuildHooks()

        let rootAfter = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: altURL)) as? [String: Any])
        let hooksAfter = try XCTUnwrap(rootAfter["hooks"] as? [String: [[String: Any]]])
        XCTAssertEqual(hooksAfter["preToolUse"] as? [[String: String]], [userHook])
        XCTAssertEqual(hooksAfter["PreToolUse"]?.count, 1)
        let group = try XCTUnwrap(hooksAfter["PreToolUse"]?.first)
        XCTAssertEqual(group["matcher"] as? String, "Shell")
        XCTAssertEqual(group["hooks"] as? [[String: String]], [userHook])
        XCTAssertFalse(fm.fileExists(atPath: script))
        XCTAssertFalse(fm.fileExists(atPath: rules))
        let cleaned = try Data(contentsOf: altURL)
        try setup.uninstallGrokBuildHooks()
        XCTAssertEqual(try Data(contentsOf: altURL), cleaned)
    }
}

final class CursorHookRegistrationTests: XCTestCase {
    func testMergePreservesExistingHooksAndIsIdempotent() throws {
        let dir = NSTemporaryDirectory() + "/cursor-reg-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/hooks.json"
        let original = Data(#"{"version":1,"extra":"keep","hooks":{"preToolUse":[{"command":"user-hook","matcher":"Shell"}],"sessionStart":[{"command":"user-start"}]}}"#.utf8)
        try original.write(to: URL(fileURLWithPath: path))
        let command = "python3 '/tmp/home with spaces/.cursor/hooks/secret_guard.py'"
        try HookRegistry.Cursor.register(at: path, command: command)
        let first = try Data(contentsOf: URL(fileURLWithPath: path))
        try HookRegistry.Cursor.register(at: path, command: command)
        XCTAssertEqual(first, try Data(contentsOf: URL(fileURLWithPath: path)))
        XCTAssertEqual(original, try Data(contentsOf: URL(fileURLWithPath: path + ".bak-secure-agent")))
        XCTAssertTrue(HookRegistry.Cursor.registered(at: path, command: command))
        let root = try JSONSerialization.jsonObject(with: first) as! [String: Any]
        XCTAssertEqual(root["extra"] as? String, "keep")
        let hooks = root["hooks"] as! [String: Any]
        XCTAssertEqual((hooks["preToolUse"] as! [[String: Any]]).count, 2)
        XCTAssertEqual((hooks["sessionStart"] as! [[String: Any]]).first?["command"] as? String, "user-start")
        try HookRegistry.Cursor.unregister(at: path, command: command)
        XCTAssertFalse(HookRegistry.Cursor.registered(at: path, command: command))
        let after = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: path))) as! [String: Any]
        XCTAssertEqual(((after["hooks"] as! [String: Any])["preToolUse"] as! [[String: Any]]).count, 1)
    }

    func testRejectsInvalidSchemaWithoutChangingFile() throws {
        let dir = NSTemporaryDirectory() + "/cursor-invalid-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }
        let path = dir + "/hooks.json"
        for text in ["bad json", #"{"version":true,"hooks":{}}"#, #"{"version":2,"hooks":{}}"#, #"{"version":1,"hooks":[]}"#, #"{"version":1,"hooks":{"preToolUse":{}}}"#] {
            let data = Data(text.utf8)
            try data.write(to: URL(fileURLWithPath: path))
            XCTAssertThrowsError(try HookRegistry.Cursor.register(at: path, command: "guard"))
            XCTAssertEqual(data, try Data(contentsOf: URL(fileURLWithPath: path)))
        }
    }

    func testEachHarnessRegistersAndUnregistersOnATempFile() throws {
        let dir = NSTemporaryDirectory() + "/hook-registry-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: dir) }

        let claude = dir + "/settings.json"
        let claudeCommand = "python3 /tmp/x/.claude/hooks/secret_guard.py"
        try HookRegistry.Claude.register(at: claude, command: claudeCommand)
        XCTAssertTrue(HookRegistry.Claude.registered(at: claude))
        try HookRegistry.Claude.unregister(at: claude)
        XCTAssertFalse(HookRegistry.Claude.registered(at: claude))

        let cursor = dir + "/hooks.json"
        let cursorCommand = "python3 '/tmp/x/.cursor/hooks/secret_guard.py'"
        try HookRegistry.Cursor.register(at: cursor, command: cursorCommand)
        XCTAssertTrue(HookRegistry.Cursor.registered(at: cursor, command: cursorCommand))
        try HookRegistry.Cursor.unregister(at: cursor, command: cursorCommand)
        XCTAssertFalse(HookRegistry.Cursor.registered(at: cursor, command: cursorCommand))
    }
}
