import XCTest
@testable import SecureAgentMenubar

final class SystemAgentDebugTests: XCTestCase {
    func testDebugPreservesOtherSettings() throws {
        let yaml = "proxy_enabled: true\nsystem_agent:\n  enabled: true\n  endpoint: \"http://localhost:11434\"\n  future: value\n  debug: false\nadvisor:\n  debug: false\n"
        let updated = try ConfigDocument(yaml).setting("debug", to: true, in: "system_agent").text
        XCTAssertTrue(ConfigDocument(updated).flag("debug", in: "system_agent"))
        XCTAssertTrue(updated.contains("  future: value\n"))
        XCTAssertTrue(updated.contains("  endpoint: \"http://localhost:11434\"\n"))
        XCTAssertTrue(updated.hasSuffix("advisor:\n  debug: false\n"))
    }

    func testAmbiguousDebugConfigurationIsRefused() {
        for yaml in ["system_agent: {debug: false}\n", "system_agent:\n  debug: false\n  debug: true\n", "system_agent:\nsystem_agent:\n", "\"system_agent\":\n  debug: false\n", "system_agent :\n  debug: false\n", "---\nsystem_agent:\n"] {
            XCTAssertThrowsError(try ConfigDocument(yaml).setting("debug", to: true, in: "system_agent"), yaml)
        }
    }

    @MainActor
    func testSetSystemAgentConfigPersistsLoopbackServerAndModel() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let configDir = root.appendingPathComponent(".config/secure-agent")
        try FileManager.default.createDirectory(at: configDir, withIntermediateDirectories: true)
        let configURL = configDir.appendingPathComponent("config.yaml")
        try "system_agent:\n  enabled: true\n  future: keep\n  debug: false\nadvisor:\n  model: \"qwen3:4b\"\n".write(to: configURL, atomically: true, encoding: .utf8)

        let suite = "SystemAgentConfigTests.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let setup = SetupManager(
            esService: FakeESService(),
            defaults: defaults,
            configurationHome: root.path,
            plistPresent: { false },
            openPane: { _ in },
            appURL: URL(fileURLWithPath: "/fixture/Secure Agent.app"),
            deferAutomaticTelemetry: true
        )

        setup.setSystemAgentConfig(endpoint: "http://127.0.0.1:1234", model: "qwen2.5-coder:3b")
        XCTAssertNil(setup.lastError)
        XCTAssertEqual(setup.systemAgentEndpoint, "http://127.0.0.1:1234")
        XCTAssertEqual(setup.systemAgentModel, "qwen2.5-coder:3b")

        let persisted = try String(contentsOf: configURL, encoding: .utf8)
        XCTAssertTrue(persisted.contains("  future: keep\n"))
        XCTAssertTrue(persisted.contains("  endpoint: \"http://127.0.0.1:1234\"\n"))
        XCTAssertTrue(persisted.contains("  model: \"qwen2.5-coder:3b\"\n"))
        XCTAssertTrue(persisted.contains("advisor:\n  model: \"qwen3:4b\""))

        // Blank model clears any explicit pin so auto-selection applies.
        setup.setSystemAgentConfig(endpoint: "127.0.0.1:8080", model: "   ")
        XCTAssertNil(setup.lastError)
        XCTAssertEqual(setup.systemAgentEndpoint, "http://127.0.0.1:8080")
        XCTAssertEqual(setup.systemAgentModel, "")
        let cleared = try String(contentsOf: configURL, encoding: .utf8)
        XCTAssertFalse(cleared.contains("qwen2.5-coder:3b"))
        XCTAssertTrue(cleared.contains("  endpoint: \"http://127.0.0.1:8080\"\n"))

        // Remote hosts are rejected without mutating the file.
        setup.setSystemAgentConfig(endpoint: "http://192.168.1.50:11434", model: "remote")
        XCTAssertNotNil(setup.lastError)
        XCTAssertEqual(setup.systemAgentEndpoint, "http://127.0.0.1:8080")
        XCTAssertEqual(try String(contentsOf: configURL, encoding: .utf8), cleared)
    }
}
