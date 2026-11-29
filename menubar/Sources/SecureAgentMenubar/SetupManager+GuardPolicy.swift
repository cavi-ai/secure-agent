import Foundation

extension SetupManager {
    // MARK: - Guard the classics (opt-in promotion from monitor to prompt)

    public struct GuardClassic: Sendable {
        public let ruleID: String
        public let mode: String
    }

    /// SSH keys, cloud creds, the keychain, and the harness's own enforcement
    /// plane ship `monitor` (quiet by default); this is the user's explicit
    /// opt-in to promote them to `prompt`. No silent deny.
    public nonisolated static let guardClassics: [GuardClassic] = [
        .init(ruleID: "ssh-keys", mode: "prompt"),
        .init(ruleID: "cloud-creds", mode: "prompt"),
        .init(ruleID: "keychain", mode: "prompt"),
        .init(ruleID: "harness-config", mode: "prompt"),
    ]

    var guardModesDir: String { "\(home)/.config/secure-agent" }
    var guardModesPath: String { "\(guardModesDir)/guard-modes.json" }

    /// The rule ids the guard ships with (mirrors DEFAULT_GUARD_RULES in
    /// secret_guard.py; the hook owns the authoritative copy).
    public static let guardRuleIDs = ["ssh-keys", "cloud-creds", "keychain", "env-files", "shell-rc", "harness-config"]

    /// Current effective mode overrides (empty = the rule ships monitor).
    /// Missing file → empty; corrupt file → the hook fails closed, so report
    /// it here too instead of pretending everything is monitor.
    public func currentGuardModes() -> (modes: [String: String], corrupt: Bool) {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: guardModesPath)) else {
            return ([:], fm.fileExists(atPath: guardModesPath))
        }
        guard let decoded = try? JSONDecoder().decode([String: String].self, from: data) else {
            return ([:], true)
        }
        guard decoded.values.allSatisfy({ ["monitor", "prompt", "deny"].contains($0) }) else { return ([:], true) }
        return (decoded, false)
    }

    /// Set one rule's mode, atomically, merging over the user's other pins.
    /// The hook reads this file on every guarded tool call — no daemon
    /// round-trip is needed (or possible: the hook is the enforcement point).
    public func setGuardMode(ruleID: String, mode: String) throws {
        guard ruleID.range(of: "^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$", options: .regularExpression) != nil else {
            throw NSError(domain: "SetupManager", code: 1,
                          userInfo: [NSLocalizedDescriptionKey: "unknown guard rule \(ruleID)"])
        }
        guard ["monitor", "prompt", "deny"].contains(mode) else {
            throw NSError(domain: "SetupManager", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "unknown mode \(mode)"])
        }
        try fm.createDirectory(atPath: guardModesDir, withIntermediateDirectories: true)
        let current = currentGuardModes()
        guard !current.corrupt else {
            throw NSError(domain: "SetupManager", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "guard-modes.json is unreadable; repair it before editing"])
        }
        var modes = current.modes
        modes[ruleID] = mode // custom rules may ship prompt/deny; monitor must be explicit
        // Atomic: a torn file makes the hook fail closed (deny everything
        // guarded) until fixed.
        try JSONEncoder().encode(modes).write(to: URL(fileURLWithPath: guardModesPath), options: .atomic)
    }

    private var guardCategoriesPath: String { "\(guardModesDir)/guard-categories.json" }
    static let guardCategoryModes = ["monitor", "session", "prompt", "deny"]

    /// Per-kind modes for untrusted-egress sends (`_category_modes` in
    /// secret_guard.py): {"untrusted-egress": {"git-push": "session"}}. A kind
    /// without an entry follows the rule's mode; a corrupt file fails closed.
    public func currentGuardCategoryModes() -> (modes: [String: String], corrupt: Bool) {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: guardCategoriesPath)) else {
            return ([:], fm.fileExists(atPath: guardCategoriesPath))
        }
        guard let decoded = try? JSONDecoder().decode([String: [String: String]].self, from: data) else {
            return ([:], true)
        }
        let modes = decoded["untrusted-egress"] ?? [:]
        guard modes.values.allSatisfy({ Self.guardCategoryModes.contains($0) }) else { return ([:], true) }
        return (modes, false)
    }

    /// Sets one kind's mode, or removes it (nil) so the kind follows the rule.
    public func setGuardCategoryMode(kind: String, mode: String?) throws {
        guard kind.range(of: "^(git-push|gh-write|network-send|mcp-send|mcp:[A-Za-z0-9_.-]{1,64})$", options: .regularExpression) != nil else {
            throw NSError(domain: "SetupManager", code: 1, userInfo: [NSLocalizedDescriptionKey: "unknown send kind \(kind)"])
        }
        if let mode, !Self.guardCategoryModes.contains(mode) {
            throw NSError(domain: "SetupManager", code: 2, userInfo: [NSLocalizedDescriptionKey: "unknown mode \(mode)"])
        }
        try fm.createDirectory(atPath: guardModesDir, withIntermediateDirectories: true)
        let current = currentGuardCategoryModes()
        guard !current.corrupt else {
            throw NSError(domain: "SetupManager", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "guard-categories.json is unreadable; repair it before editing"])
        }
        var modes = current.modes
        modes[kind] = mode
        try JSONEncoder().encode(["untrusted-egress": modes]).write(to: URL(fileURLWithPath: guardCategoriesPath), options: .atomic)
    }

    /// Writes the three classics as `prompt` into `guard-modes.json` — the
    /// same mode-override file the hook reads (`_mode_overrides` in
    /// secret_guard.py). Merges over any existing entries so the user's own
    /// edits are never clobbered.
    public func enableGuardClassics() {
        lastError = nil
        do {
            try fm.createDirectory(atPath: guardModesDir, withIntermediateDirectories: true)
            let current = currentGuardModes()
            guard !current.corrupt else {
                throw NSError(domain: "SetupManager", code: 3,
                              userInfo: [NSLocalizedDescriptionKey: "guard-modes.json is unreadable; repair it before editing"])
            }
            var modes = current.modes
            for c in Self.guardClassics { modes[c.ruleID] = c.mode }
            // Atomic: a torn guard-modes.json (app killed mid-write) would make
            // the hook's config load fail — and the hook fails CLOSED on
            // corrupt config, so a torn write turns every guarded action into
            // a deny until the file is fixed.
            try JSONEncoder().encode(modes).write(to: URL(fileURLWithPath: guardModesPath), options: .atomic)
            didGuardClassics = true
        } catch {
            report(error)
        }
    }
}
