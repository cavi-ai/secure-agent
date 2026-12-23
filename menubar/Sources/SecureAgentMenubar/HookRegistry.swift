import CryptoKit
import Darwin
import Foundation

/// Harness hook installation and per-harness settings registration.
enum HookRegistry {
    static func configurationDirectory(harness: String, home: String) -> String {
        switch harness {
        case "grok-build": return "\(home)/.grok"
        case "cursor": return "\(home)/.cursor"
        case "antigravity": return "\(home)/.gemini/config"
        case "opencode": return "\(home)/.config/opencode"
        default: return "\(home)/.\(harness)"
        }
    }

    static func hookDirectory(harness: String, home: String) -> String {
        switch harness {
        case "grok-build": return "\(home)/.config/secure-agent/hooks/grok-build"
        case "cursor": return "\(home)/.cursor/hooks"
        case "openclaw": return "\(home)/.openclaw/extensions/secure-agent"
        case "hermes": return "\(home)/.hermes/plugins/secure-agent"
        case "opencode": return "\(home)/.config/opencode/plugins/secure-agent"
        case "antigravity": return "\(home)/.config/secure-agent/hooks/antigravity"
        default: return "\(home)/.\(harness)/hooks"
        }
    }

    /// Hook scripts shipped in a bundled hooks directory (tests excluded), and
    /// guard-rules.json, which secret_guard.py loads from its own directory.
    static func hookFileNames(in dir: String) throws -> [String] {
        let names = try FileManager.default.contentsOfDirectory(atPath: dir)
            .filter { ($0.hasSuffix(".py") && !$0.hasPrefix("test_")) || $0 == "guard-rules.json" }
        return hookInstallOrder(names)
    }

    static func hookInstallOrder(_ names: [String]) -> [String] {
        // Keep the old adapter working until the new guard and its imports are in place.
        let entrypoints = ["secret_guard.py", "harness_guard.py"]
        return names.filter { !entrypoints.contains($0) }.sorted() + entrypoints.filter { names.contains($0) }
    }

    private static func guardAssets(in dir: String, followSymlink: Bool = false) -> [String]? {
        let flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (followSymlink ? 0 : O_NOFOLLOW)
        let fd = Darwin.open(dir + "/secret_guard.py", flags)
        guard fd >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        let prefix = "#!/usr/bin/env python3\n# secure-agent-hook: secret_guard\n"
        let depPrefix = "# secure-agent-hook-dependency: "
        let assets = ["secret_guard.py", "activity_log.py", "injection_scan.py", "guard-rules.json"]
        do {
            guard let data = try file.read(upToCount: 4096) else { return assets }
            let text = String(decoding: data, as: UTF8.self)
            guard text.hasPrefix(prefix) else { return assets }
            var deps: [String] = []
            for rawLine in text.dropFirst(prefix.count).split(separator: "\n", omittingEmptySubsequences: false) {
                let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : String(rawLine)
                guard line.hasPrefix(depPrefix) else { break }
                let name = line.dropFirst(depPrefix.count).trimmingCharacters(in: .whitespaces)
                guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\\"), !deps.contains(name) else {
                    continue
                }
                deps.append(name)
            }
            return assets + deps
        } catch {
            return nil
        }
    }

    /// A selected path must never install into unrelated harnesses. Validate
    /// registration before replacing scripts, then use atomic file writes.
    static func installSelectedHooks(harness: String, bundledDir: String, home: String) throws {
        guard FirstUseSetupState.supportsHook(harness) else {
            throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "This harness has no supported guard hook."])
        }
        let fm = FileManager.default
        if harness == "claude", Claude.marketplaceEnabled(home: home) {
            if Claude.nativeRoutePresent(home: home) {
                throw NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "Both marketplace and manual Claude hooks are configured. Remove one route to avoid duplicate hooks."])
            }
            guard Claude.marketplacePath(home: home) != nil else {
                throw NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "The enabled Secure Agent Claude plugin is missing or invalid. Reinstall it or disable it in Claude settings before installing manual hooks."])
            }
            return
        }
        if ["antigravity", "hermes", "opencode"].contains(harness) {
            try installAdditionalHooks(harness: harness, bundledDir: bundledDir, home: home)
            return
        }
        if harness == "openclaw" {
            let target = hookDirectory(harness: harness, home: home)
            if fm.fileExists(atPath: target) {
                guard let data = fm.contents(atPath: target + "/package.json"),
                      let package = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      package["name"] as? String == "@cavi-ai/secure-agent-openclaw" else {
                    throw NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "The OpenClaw plugin directory belongs to another installation; it was left unchanged."])
                }
            }
            // Read every source before creating or replacing the plugin.
            var files: [String: Data] = [:]
            for file in try hookFileNames(in: bundledDir) {
                files[file] = try Data(contentsOf: URL(fileURLWithPath: bundledDir + "/" + file))
            }
            for file in ["package.json", "openclaw.plugin.json", "index.mjs"] {
                files[file] = try Data(contentsOf: URL(fileURLWithPath: bundledDir + "/openclaw/" + file))
            }
            try fm.createDirectory(atPath: target, withIntermediateDirectories: true)
            for name in hookInstallOrder(Array(files.keys)) {
                guard let data = files[name], fm.contents(atPath: target + "/" + name) != data else { continue }
                try data.write(to: URL(fileURLWithPath: target + "/" + name), options: .atomic)
            }
            return
        }
        let settings: String
        if harness == "grok-build" { settings = GrokBuild.hooksPath(home: home) }
        else { settings = "\(home)/.\(harness)/" + (harness == "claude" ? "settings.json" : "hooks.json") }
        var original: Data?
        if harness == "codex" { (_, original) = try Codex.config(at: settings) }
        else if harness == "grok-build" { (_, original) = try GrokBuild.config(at: settings) }
        else if harness == "cursor" { (_, original) = try Cursor.config(at: settings) }
        else if let data = fm.contents(atPath: settings), !data.isEmpty {
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "Claude settings.json is not valid JSON; installed hooks were left unchanged."])
            }
            guard root["disableAllHooks"] == nil || root["disableAllHooks"] as? Bool == false else {
                throw NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "Claude has disabled hooks. Enable hooks in Claude settings before installing this path."])
            }
            let registration = root["hooks"] as? [String: Any]
            guard (root["hooks"] == nil || registration != nil),
                  ["PreToolUse", "PostToolUse"].allSatisfy({ event in
                      guard let groups = registration?[event] else { return true }
                      guard let groups = groups as? [[String: Any]] else { return false }
                      return groups.allSatisfy { $0["hooks"] == nil || $0["hooks"] is [[String: Any]] }
                  }) else {
                throw NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "Claude hook settings have an unsupported structure; installed hooks were left unchanged."])
            }
            original = data
        }
        if let original, !fm.fileExists(atPath: settings + ".bak-secure-agent") {
            try original.write(to: URL(fileURLWithPath: settings + ".bak-secure-agent"), options: .atomic)
        }
        let target = hookDirectory(harness: harness, home: home)
        let hooks = try hookFileNames(in: bundledDir)
        try fm.createDirectory(atPath: target, withIntermediateDirectories: true)
        for hook in hooks {
            try Data(contentsOf: URL(fileURLWithPath: "\(bundledDir)/\(hook)"))
                .write(to: URL(fileURLWithPath: "\(target)/\(hook)"), options: .atomic)
        }
        let command = selectedHookCommand(harness: harness, home: home)
        if harness == "codex" { try Codex.register(at: settings, command: command) }
        else if harness == "claude" { try Claude.register(at: settings, command: command) }
        else if harness == "grok-build" {
            try GrokBuild.register(at: settings, command: command)
            // Best-effort cleanup of Secure Agent's legacy Cursor entry.
            let legacyCursorPath = "\(home)/.cursor/hooks.json"
            let legacyCursorCommand = selectedHookCommand(harness: "cursor", home: home)
            if fm.fileExists(atPath: legacyCursorPath),
               Cursor.containsCommand(at: legacyCursorPath, command: legacyCursorCommand) {
                try? Cursor.unregister(at: legacyCursorPath, command: legacyCursorCommand)
            }
        }
        else { try Cursor.register(at: settings, command: command) }
    }

    static func selectedHookCommand(harness: String, home: String) -> String {
        let adapter = !["claude", "grok-build", "cursor"].contains(harness)
        let script = adapter ? "harness_guard.py" : "secret_guard.py"
        let command = "python3 '" + "\(hookDirectory(harness: harness, home: home))/\(script)".replacingOccurrences(of: "'", with: "'\"'\"'") + "'"
        return command + (adapter ? " " + harness : "")
    }

    static func legacyAntigravityCommand(home: String) -> String {
        "python3 '" + (home + "/.gemini/secure-agent/hooks/harness_guard.py").replacingOccurrences(of: "'", with: "'\"'\"'") + "' antigravity"
    }

    static func selectedHooksInstalled(harness: String, home: String) -> Bool {
        guard FirstUseSetupState.supportsHook(harness) else { return false }
        let fm = FileManager.default
        if harness == "claude", Claude.marketplaceEnabled(home: home) { return Claude.marketplacePath(home: home) != nil }
        let dir = hookDirectory(harness: harness, home: home)
        guard let assets = guardAssets(in: dir, followSymlink: true),
              assets.allSatisfy({ fm.fileExists(atPath: "\(dir)/\($0)") }) else { return false }
        if ["antigravity", "hermes", "opencode"].contains(harness) {
            guard fm.fileExists(atPath: dir + "/harness_guard.py") else { return false }
            switch harness {
            case "antigravity": return Antigravity.registered(at: home + "/.gemini/config/hooks.json", command: selectedHookCommand(harness: harness, home: home))
            case "hermes": return fm.fileExists(atPath: dir + "/__init__.py") && Hermes.registered(at: home + "/.hermes/config.yaml")
            default: return fm.fileExists(atPath: dir + "/index.js") && fm.fileExists(atPath: dir + "/package.json") && OpenCode.registered(home: home)
            }
        }
        if harness == "openclaw" {
            return ["harness_guard.py", "package.json", "openclaw.plugin.json", "index.mjs"].allSatisfy { fm.fileExists(atPath: "\(dir)/\($0)") }
        }
        let command = selectedHookCommand(harness: harness, home: home)
        if harness == "codex" {
            return fm.fileExists(atPath: dir + "/harness_guard.py") && Codex.registered(at: "\(home)/.codex/hooks.json", command: command)
        }
        if harness == "grok-build" { return GrokBuild.registered(at: GrokBuild.hooksPath(home: home), command: command) }
        if harness == "cursor" { return Cursor.registered(at: "\(home)/.cursor/hooks.json", command: command) }
        let path = "\(home)/.claude/settings.json"
        guard let data = fm.contents(atPath: path),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              (root["disableAllHooks"] == nil || root["disableAllHooks"] as? Bool == false),
              let hooks = root["hooks"] as? [String: Any] else { return false }
        // Existing installations used the unquoted canonical command. Accept
        // that spelling only when the path contains no shell metacharacters.
        let legacySafe = home.rangeOfCharacter(from: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-." ).inverted) == nil
        let commands = legacySafe ? [command, "python3 \(dir)/secret_guard.py"] : [command]
        return ["PreToolUse", "PostToolUse"].allSatisfy { event in
            commands.contains { Claude.groupsContainGuard(hooks[event] as? [[String: Any]] ?? [], command: $0) }
        }
    }

    /// Codex user hooks use matcher groups; trust remains owned by Codex.
    enum Codex {
        static func config(at path: String) throws -> ([String: Any], Data?) {
            guard FileManager.default.fileExists(atPath: path) else { return ([:], nil) }
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  root["hooks"] == nil || root["hooks"] is [String: Any] else { throw invalidConfig() }
            let hooks = root["hooks"] as? [String: Any] ?? [:]
            for event in ["PreToolUse", "PostToolUse"] {
                if let groups = hooks[event] {
                    guard let groups = groups as? [[String: Any]],
                          groups.allSatisfy({ $0["hooks"] is [[String: Any]] }) else { throw invalidConfig() }
                }
            }
            return (root, data)
        }

        private static func invalidConfig() -> NSError {
            NSError(domain: "SetupManager", code: 5, userInfo: [NSLocalizedDescriptionKey: "Codex hooks.json has an invalid or unsupported structure; it was left unchanged."])
        }

        private static func contains(_ groups: [[String: Any]], command: String) -> Bool {
            groups.contains { group in
                group["matcher"] == nil && (group["hooks"] as? [[String: Any]] ?? []).contains {
                    $0["command"] as? String == command && $0["type"] as? String == "command" &&
                    ($0["async"] == nil || $0["async"] as? Bool == false)
                }
            }
        }

        static func register(at path: String, command: String) throws {
            var (root, original) = try config(at: path)
            var hooks = root["hooks"] as? [String: Any] ?? [:]
            var changed = false
            for event in ["PreToolUse", "PostToolUse"] {
                var groups = hooks[event] as? [[String: Any]] ?? []
                if !contains(groups, command: command) {
                    groups.append(["hooks": [["type": "command", "command": command, "timeout": 60]]])
                    hooks[event] = groups
                    changed = true
                }
            }
            guard changed else { return }
            let fm = FileManager.default
            try fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            if let original, !fm.fileExists(atPath: path + ".bak-secure-agent") {
                try original.write(to: URL(fileURLWithPath: path + ".bak-secure-agent"), options: .atomic)
            }
            root["hooks"] = hooks
            try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
                .write(to: URL(fileURLWithPath: path), options: .atomic)
        }

        static func registered(at path: String, command: String) -> Bool {
            guard let (root, _) = try? config(at: path), let hooks = root["hooks"] as? [String: Any] else { return false }
            return ["PreToolUse", "PostToolUse"].allSatisfy { contains(hooks[$0] as? [[String: Any]] ?? [], command: command) }
        }

        static func unregister(at path: String, command: String) throws {
            guard FileManager.default.fileExists(atPath: path) else { return }
            var (root, _) = try config(at: path)
            var hooks = root["hooks"] as? [String: Any] ?? [:]
            for event in ["PreToolUse", "PostToolUse"] {
                hooks[event] = (hooks[event] as? [[String: Any]] ?? []).compactMap { group -> [String: Any]? in
                    let kept = (group["hooks"] as? [[String: Any]] ?? []).filter { $0["command"] as? String != command }
                    guard !kept.isEmpty else { return nil }
                    var group = group
                    group["hooks"] = kept
                    return group
                }
            }
            root["hooks"] = hooks
            try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
                .write(to: URL(fileURLWithPath: path), options: .atomic)
        }
    }

    /// Overwrites each installed hook whose SHA-256 differs from the bundled
    /// copy and creates missing ones; identical files are left untouched.
    /// Uses atomic writes so running hooks never see a deleted or partial file.
    /// Returns the names written.
    @discardableResult
    static func refreshInstalledHooks(bundledDir: String, installedDir: String) throws -> [String] {
        var refreshed: [String] = []
        for hook in try hookFileNames(in: bundledDir) {
            let src = "\(bundledDir)/\(hook)"
            let dst = "\(installedDir)/\(hook)"
            let data = try Data(contentsOf: URL(fileURLWithPath: src))
            let srcHash = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
            if let installed = fileSHA256(dst), installed == srcHash { continue }
            try data.write(to: URL(fileURLWithPath: dst), options: .atomic)
            refreshed.append(hook)
        }
        return refreshed
    }

    private static func fileSHA256(_ path: String) -> String? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    /// Claude Code settings.json registration.
    enum Claude {
        static func marketplaceEnabled(home: String) -> Bool {
            guard let data = FileManager.default.contents(atPath: home + "/.claude/settings.json"),
                  let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let plugins = root["enabledPlugins"] as? [String: Any] else { return false }
            return plugins["secure-agent@cavi-ai"] as? Bool == true
        }

        static func nativeRoutePresent(home: String) -> Bool {
            guard let data = FileManager.default.contents(atPath: home + "/.claude/settings.json"),
                  let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            let command = selectedHookCommand(harness: "claude", home: home)
            let safe = home.rangeOfCharacter(from: CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-.").inverted) == nil
            let commands = safe ? [command, "python3 \(home)/.claude/hooks/secret_guard.py"] : [command]
            return ["PreToolUse", "PostToolUse"].contains { event in
                (hooks[event] as? [[String: Any]] ?? []).contains { group in
                    (group["hooks"] as? [[String: Any]] ?? []).contains { hook in
                        guard let value = hook["command"] as? String else { return false }
                        return commands.contains(value)
                    }
                }
            }
        }

        static func marketplacePath(home: String) -> String? {
            let fm = FileManager.default
            let claude = home + "/.claude"
            func object(_ path: String) -> [String: Any]? {
                guard let attrs = try? fm.attributesOfItem(atPath: path), attrs[.type] as? FileAttributeType == .typeRegular,
                      let size = attrs[.size] as? NSNumber, size.intValue <= 1 << 20,
                      let data = fm.contents(atPath: path) else { return nil }
                return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
            }
            guard let settings = object(claude + "/settings.json"),
                  settings["disableAllHooks"] == nil || settings["disableAllHooks"] as? Bool == false,
                  let enabled = settings["enabledPlugins"] as? [String: Any], enabled["secure-agent@cavi-ai"] as? Bool == true,
                  let registry = object(claude + "/plugins/installed_plugins.json"), registry["version"] as? Int == 2,
                  let plugins = registry["plugins"] as? [String: Any],
                  let entries = plugins["secure-agent@cavi-ai"] as? [[String: Any]] else { return nil }
            let homeReal = URL(fileURLWithPath: home).resolvingSymlinksInPath().standardizedFileURL.path
            let base = homeReal + "/.claude/plugins/cache/cavi-ai/secure-agent"
            guard URL(fileURLWithPath: base).resolvingSymlinksInPath().standardizedFileURL.path == base else { return nil }
            for entry in entries {
                guard entry["scope"] as? String == "user", let path = entry["installPath"] as? String,
                      path.hasPrefix("/"), URL(fileURLWithPath: path).standardizedFileURL.path == path else { continue }
                let real = URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
                let manifestPath = real + "/.claude-plugin/plugin.json"
                let configPath = real + "/hooks/hooks.json"
                guard real.hasPrefix(base + "/"),
                      [manifestPath, configPath].allSatisfy({ URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path == $0 }),
                      object(manifestPath)?["name"] as? String == "secure-agent",
                      let config = object(configPath), let hooks = config["hooks"] as? [String: Any] else { continue }
                func matches(_ event: String, _ expected: [String]) -> Bool {
                    guard let groups = hooks[event] as? [[String: Any]], groups.count == expected.count else { return false }
                    return zip(groups, expected).allSatisfy { group, matcher in
                        guard group["matcher"] as? String == matcher, let commands = group["hooks"] as? [[String: Any]], commands.count == 1 else { return false }
                        return commands[0]["type"] as? String == "command" && commands[0]["command"] as? String == "python3 \"${CLAUDE_PLUGIN_ROOT}/hooks/secret_guard.py\""
                    }
                }
                let valid = (matches("PreToolUse", ["*"]) && matches("PostToolUse", ["*"])) ||
                    (matches("PreToolUse", ["Bash", "Read|Grep|Glob|Write|Edit|MultiEdit|NotebookEdit"]) && matches("PostToolUse", [".*"]))
                guard valid, let assets = HookRegistry.guardAssets(in: real + "/hooks"), assets.allSatisfy({ name in
                    let file = real + "/hooks/" + name
                    guard URL(fileURLWithPath: file).resolvingSymlinksInPath().standardizedFileURL.path == file,
                          let attrs = try? fm.attributesOfItem(atPath: file) else { return false }
                    return attrs[.type] as? FileAttributeType == .typeRegular
                }) else { continue }
                return real
            }
            return nil
        }
        /// Path-parameterized core of registerClaudeHooks (tests use temp files).
        static func register(at path: String, command: String) throws {
            let fm = FileManager.default
            var root: [String: Any] = [:]
            if let data = fm.contents(atPath: path), !data.isEmpty {
                guard let parsed = try? JSONSerialization.jsonObject(with: data),
                      let dict = parsed as? [String: Any] else {
                    throw NSError(domain: "SetupManager", code: 3,
                                  userInfo: [NSLocalizedDescriptionKey: "~/.claude/settings.json is not valid JSON — not touching it; fix or back it up first"])
                }
                root = dict
                // Backup before any mutation of a file we don't own.
                if !fm.fileExists(atPath: path + ".bak-secure-agent") {
                    try data.write(to: URL(fileURLWithPath: path + ".bak-secure-agent"), options: .atomic)
                }
            }
            var hooks = root["hooks"] as? [String: Any] ?? [:]
            for eventName in ["PreToolUse", "PostToolUse"] {
                var groups = hooks[eventName] as? [[String: Any]] ?? []
                if !Self.groupsContainGuard(groups, command: command) {
                    groups.append([
                        "matcher": "*",
                        "hooks": [["type": "command", "command": command]],
                    ])
                }
                hooks[eventName] = groups
            }
            root["hooks"] = hooks
            try fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }

        static func registered(at path: String) -> Bool {
            guard let data = FileManager.default.contents(atPath: path),
                  let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            return ["PreToolUse", "PostToolUse"].allSatisfy {
                Self.groupsContainGuard(hooks[$0] as? [[String: Any]] ?? [])
            }
        }

        /// Throws when the file exists but cannot be read, parsed or written:
        /// its hook scripts must then stay in place.
        static func unregister(at path: String) throws {
            guard let data = FileManager.default.contents(atPath: path) else {
                if FileManager.default.fileExists(atPath: path) { throw unreadable() }
                return
            }
            guard var root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw unreadable() }
            guard var hooks = root["hooks"] as? [String: Any] else { return }
            for eventName in ["PreToolUse", "PostToolUse"] {
                let groups = (hooks[eventName] as? [[String: Any]] ?? []).compactMap { group -> [String: Any]? in
                    let kept = (group["hooks"] as? [[String: Any]] ?? []).filter { h in
                        guard let cmd = h["command"] as? String else { return true }
                        return !cmd.contains("/.claude/hooks/secret_guard.py")
                    }
                    if kept.isEmpty { return nil }
                    var g = group
                    g["hooks"] = kept
                    return g
                }
                hooks[eventName] = groups
            }
            root["hooks"] = hooks
            try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
                .write(to: URL(fileURLWithPath: path), options: .atomic)
        }

        private static func unreadable() -> NSError {
            NSError(domain: "SetupManager", code: 3, userInfo: [NSLocalizedDescriptionKey: "Claude settings.json is not valid JSON; its Secure Agent hooks were left registered."])
        }

        fileprivate static func groupsContainGuard(_ groups: [[String: Any]], command: String? = nil) -> Bool {
            for group in groups {
                for h in group["hooks"] as? [[String: Any]] ?? [] {
                    if let command {
                        if h["command"] as? String == command && h["type"] as? String == "command" &&
                            (group["matcher"] == nil || group["matcher"] as? String == "*") { return true }
                        continue
                    }
                    if let cmd = h["command"] as? String, cmd.contains("/.claude/hooks/secret_guard.py") {
                        return true
                    }
                }
            }
            return false
        }
    }

    /// Grok Build native tool hooks (~/.grok/hooks/secure-agent.json).
    /// Hook scripts live in ~/.config/secure-agent/hooks/grok-build/ because
    /// Grok Build parses ~/.grok/hooks/*.json as hook configuration files.
    enum GrokBuild {
        static func hooksPath(home: String) -> String { "\(home)/.grok/hooks/secure-agent.json" }

        static func config(at path: String) throws -> ([String: Any], Data?) {
            let fm = FileManager.default
            guard fm.fileExists(atPath: path) else { return (["hooks": [:]], nil) }
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  root["hooks"] == nil || root["hooks"] is [String: Any] else {
                throw invalidConfig()
            }
            let hooks = root["hooks"] as? [String: Any] ?? [:]
            for event in ["PreToolUse", "PostToolUse"] {
                if let groups = hooks[event] {
                    guard let groups = groups as? [[String: Any]],
                          groups.allSatisfy({ $0["hooks"] == nil || $0["hooks"] is [[String: Any]] }) else {
                        throw invalidConfig()
                    }
                }
            }
            return (root, data)
        }

        private static func invalidConfig() -> NSError {
            NSError(domain: "SetupManager", code: 4,
                    userInfo: [NSLocalizedDescriptionKey: "Grok Build hooks configuration has an invalid or unsupported schema; it was left unchanged."])
        }

        private static func contains(_ groups: [[String: Any]], command: String, requireFailClosed: Bool) -> Bool {
            groups.contains { group in
                group["matcher"] == nil && (group["hooks"] as? [[String: Any]] ?? []).contains {
                    guard $0["command"] as? String == command,
                          ($0["type"] == nil || $0["type"] as? String == "command"),
                          let timeout = $0["timeout"] as? NSNumber,
                          CFGetTypeID(timeout) != CFBooleanGetTypeID(),
                          timeout == 60 else { return false }
                    return !requireFailClosed || ($0["failClosed"] as? Bool == true)
                }
            }
        }

        static func containsCommand(at path: String, command: String) -> Bool {
            guard let (root, _) = try? config(at: path),
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            return ["PreToolUse", "PostToolUse"].contains { event in
                (hooks[event] as? [[String: Any]] ?? []).contains { group in
                    (group["hooks"] as? [[String: Any]] ?? []).contains { ($0["command"] as? String) == command }
                }
            }
        }

        static func register(at path: String, command: String) throws {
            var (root, original) = try config(at: path)
            var hooks = root["hooks"] as? [String: Any] ?? [:]
            var changed = false
            for (event, requireFailClosed) in [("PreToolUse", true), ("PostToolUse", false)] {
                var groups = hooks[event] as? [[String: Any]] ?? []
                if !contains(groups, command: command, requireFailClosed: requireFailClosed) {
                    var entry: [String: Any] = ["type": "command", "command": command, "timeout": 60]
                    if requireFailClosed { entry["failClosed"] = true }
                    groups.append(["hooks": [entry]])
                    hooks[event] = groups
                    changed = true
                }
            }
            guard changed else { return }
            let fm = FileManager.default
            try fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            if let original, !fm.fileExists(atPath: path + ".bak-secure-agent") {
                try original.write(to: URL(fileURLWithPath: path + ".bak-secure-agent"), options: .atomic)
            }
            root["hooks"] = hooks
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }

        static func registered(at path: String, command: String) -> Bool {
            guard let (root, _) = try? config(at: path),
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            return contains(hooks["PreToolUse"] as? [[String: Any]] ?? [], command: command, requireFailClosed: true)
                && contains(hooks["PostToolUse"] as? [[String: Any]] ?? [], command: command, requireFailClosed: false)
        }

        static func unregister(at path: String, command: String) throws {
            guard FileManager.default.fileExists(atPath: path) else { return }
            var (root, _) = try config(at: path)
            var hooks = root["hooks"] as? [String: Any] ?? [:]
            for event in ["PreToolUse", "PostToolUse"] {
                guard let groups = hooks[event] as? [[String: Any]] else { continue }
                hooks[event] = groups.compactMap { group -> [String: Any]? in
                    let kept = (group["hooks"] as? [[String: Any]] ?? []).filter { ($0["command"] as? String) != command }
                    guard !kept.isEmpty else { return nil }
                    var group = group
                    group["hooks"] = kept
                    return group
                }
            }
            root["hooks"] = hooks
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }
    }

    /// Legacy Cursor native tool hooks (hooks.json), kept for migration cleanup and uninstall.
    enum Cursor {
        /// Cursor's native pre/post hooks cover all tool types. Keep user hooks
        /// and settings, reject unsupported schemas, and back up before mutation.
        static func config(at path: String) throws -> ([String: Any], Data?) {
            let fm = FileManager.default
            guard fm.fileExists(atPath: path) else { return (["version": 1, "hooks": [:]], nil) }
            let data = try Data(contentsOf: URL(fileURLWithPath: path))
            guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let version = root["version"] as? NSNumber, version == 1,
                  CFGetTypeID(version) != CFBooleanGetTypeID(),
                  let hooks = root["hooks"] as? [String: Any],
                  ["preToolUse", "postToolUse"].allSatisfy({ hooks[$0] == nil || hooks[$0] is [[String: Any]] }) else {
                throw NSError(domain: "SetupManager", code: 4,
                              userInfo: [NSLocalizedDescriptionKey: "Cursor hooks.json has an invalid or unsupported schema; it was left unchanged."])
            }
            return (root, data)
        }

        static func containsCommand(at path: String, command: String) -> Bool {
            guard let (root, _) = try? config(at: path),
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            return ["preToolUse", "postToolUse"].contains { event in
                (hooks[event] as? [[String: Any]] ?? []).contains {
                    ($0["command"] as? String) == command
                }
            }
        }

        static func register(at path: String, command: String) throws {
            var (root, original) = try config(at: path)
            var hooks = root["hooks"] as! [String: Any]
            var changed = false
            for event in ["preToolUse", "postToolUse"] {
                var entries = hooks[event] as? [[String: Any]] ?? []
                if !entries.contains(where: { ($0["command"] as? String) == command && $0["matcher"] == nil
                        && ($0["type"] == nil || ($0["type"] as? String) == "command") }) {
                    entries.append(["command": command])
                    hooks[event] = entries
                    changed = true
                }
            }
            guard changed else { return }
            let fm = FileManager.default
            try fm.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            // Preserve the first pre-install snapshot; a repeated install must not
            // replace it with a snapshot containing our own registrations.
            if let original, !fm.fileExists(atPath: path + ".bak-secure-agent") {
                try original.write(to: URL(fileURLWithPath: path + ".bak-secure-agent"), options: .atomic)
            }
            root["hooks"] = hooks
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }

        static func registered(at path: String, command: String) -> Bool {
            guard let (root, _) = try? config(at: path),
                  let hooks = root["hooks"] as? [String: Any] else { return false }
            return ["preToolUse", "postToolUse"].allSatisfy { event in
                (hooks[event] as? [[String: Any]] ?? []).contains {
                    ($0["command"] as? String) == command && $0["matcher"] == nil
                        && ($0["type"] == nil || ($0["type"] as? String) == "command")
                }
            }
        }

        static func unregister(at path: String, command: String) throws {
            guard FileManager.default.fileExists(atPath: path) else { return }
            var (root, _) = try config(at: path)
            var hooks = root["hooks"] as! [String: Any]
            for event in ["preToolUse", "postToolUse"] {
                if let entries = hooks[event] as? [[String: Any]] {
                    hooks[event] = entries.filter { ($0["command"] as? String) != command }
                }
            }
            root["hooks"] = hooks
            let data = try JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys])
            try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        }
    }

    /// Runs the guard at hook with a harmless Read and checks it answers allow.
    /// environment replaces the inherited one when set (tests point the
    /// activity log at a temporary file).
    static func selfTestHook(at hook: String, environment: [String: String]? = nil) async -> String? {
        let probeID = environment?["SECURE_AGENT_PROBE_ID"]
        let path = probeID.map { "/secure-agent-probe/\($0)/inert.txt" } ?? "/tmp/secure-agent-self-test-allow.txt"
        var payload: [String: Any] = ["hook_event_name": "PreToolUse", "tool_name": "Read", "tool_input": ["file_path": path]]
        if let probeID { payload["secure_agent_probe"] = probeID }
        guard let stdinData = try? JSONSerialization.data(withJSONObject: payload) else { return "internal: payload encoding" }

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = ["python3", hook]
        if let environment {
            p.environment = environment
        }
        let inPipe = Pipe(), outPipe = Pipe(), errPipe = Pipe()
        p.standardInput = inPipe
        p.standardOutput = outPipe
        p.standardError = errPipe
        do {
            try p.run()
            inPipe.fileHandleForWriting.write(stdinData)
            inPipe.fileHandleForWriting.closeFile()
        } catch {
            return "could not launch python3: \(error.localizedDescription)"
        }

        // Hooks answer in well under a second; don't hang the wizard. Read
        // stdout/stderr CONCURRENTLY with the wait — a hook that writes more
        // than the 64KB pipe buffer before exiting would otherwise deadlock
        // against the busy-wait and false-fail as a timeout.
        async let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        async let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        let deadline = Date().addingTimeInterval(10)
        while p.isRunning && Date() < deadline {
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        if p.isRunning {
            p.terminate()
            return "hook timed out after 10s"
        }
        let errText = String(data: await errData, encoding: .utf8) ?? ""
        let out = String(data: await outData, encoding: .utf8) ?? ""
        guard p.terminationStatus == 0 else { return "hook exited unsuccessfully; the check did not pass" }
        guard let json = try? JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any] else {
            if let lastError = errText.split(separator: "\n").last {
                return "hook produced no JSON: \(lastError)"
            }
            return "hook produced no JSON (python3 missing or hook crashed)"
        }
        if let probeID {
            return json["permission"] as? String == "deny" && json["secure_agent_probe"] as? String == probeID
                ? nil : "hook did not return the daemon's inert deny receipt"
        }
        if json["permission"] as? String == "allow" {
            return nil
        }
        return "hook answered \(json["permission"] ?? "nothing") for a harmless read — expected allow"
    }
}
