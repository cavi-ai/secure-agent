import XCTest
@testable import SecureAgentMenubar

final class UpdateManagerTests: XCTestCase {
    func testIsNewer() {
        // Remote final newer than local rc/describe.
        XCTAssertTrue(UpdateManager.isNewer(remoteTag: "v0.9.0", localVersion: "v0.9.0-rc.3"))
        XCTAssertTrue(UpdateManager.isNewer(remoteTag: "v0.9.0", localVersion: "v0.9.0-rc.3-2-gaddc4b4"))
        // Remote rc newer than older base.
        XCTAssertTrue(UpdateManager.isNewer(remoteTag: "v0.10.0-rc.1", localVersion: "v0.9.0-rc.3"))
        // Not newer: same tag, post-tag local, older remote, local final.
        XCTAssertFalse(UpdateManager.isNewer(remoteTag: "v0.9.0-rc.3", localVersion: "v0.9.0-rc.3"))
        XCTAssertFalse(UpdateManager.isNewer(remoteTag: "v0.9.0-rc.3", localVersion: "v0.9.0-rc.3-2-gaddc4b4"))
        XCTAssertFalse(UpdateManager.isNewer(remoteTag: "v0.9.0-rc.2", localVersion: "v0.9.0-rc.3"))
        XCTAssertFalse(UpdateManager.isNewer(remoteTag: "v0.9.0-rc.1", localVersion: "v0.9.0"))
    }

    func testExpectedSHA256() {
        let sums = """
        abc123  SecureAgent-v0.9.0.dmg
        deadbeef  dist/SecureAgent-v0.9.1.dmg
        short  bad-line
        """
        XCTAssertNil(UpdateManager.expectedSHA256(sums, filename: "SecureAgent-v0.9.0.dmg")) // abc123 not 64 chars
        XCTAssertEqual(UpdateManager.expectedSHA256(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  dist/SecureAgent-v1.dmg\n",
            filename: "SecureAgent-v1.dmg"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertNil(UpdateManager.expectedSHA256("", filename: "x.dmg"))
    }

    func testConflictingChecksumsAreRejected() {
        let first = String(repeating: "a", count: 64)
        let second = String(repeating: "b", count: 64)
        XCTAssertNil(UpdateManager.expectedSHA256(
            "\(first)  dist/update.dmg\n\(second)  update.dmg\n", filename: "update.dmg"))
        XCTAssertEqual(UpdateManager.expectedSHA256(
            "\(first)  dist/update.dmg\n\(first)  update.dmg\n", filename: "update.dmg"), first)
        XCTAssertNil(UpdateManager.expectedSHA256(
            "\(String(repeating: "z", count: 64))  update.dmg\n", filename: "update.dmg"))
    }

    func testDiscoverRepoFindsThisCheckout() {
        // Start from this test file's own path — walking up must reach the repo.
        let here = URL(fileURLWithPath: #filePath)
        let found = UpdateManager.discoverRepo(from: here)
        XCTAssertNotNil(found)
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(found ?? "")/packaging/update_nightly.sh"))
    }

    func testDiscoverRepoRecognizesGitDirectoryAndWorktreeFile() throws {
        let fm = FileManager.default
        let fixtures = fm.temporaryDirectory.appendingPathComponent("repo-discovery-\(UUID().uuidString)")
        try fm.createDirectory(at: fixtures, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: fixtures) }

        for gitMarkerIsFile in [false, true] {
            let root = fixtures.appendingPathComponent(gitMarkerIsFile ? "worktree" : "checkout")
            let app = root.appendingPathComponent("dist/Secure Agent.app")
            let script = root.appendingPathComponent("packaging/update_nightly.sh")
            try fm.createDirectory(at: app, withIntermediateDirectories: true)
            try fm.createDirectory(at: script.deletingLastPathComponent(), withIntermediateDirectories: true)
            if gitMarkerIsFile {
                try Data("gitdir: /synthetic/worktrees/test\n".utf8).write(to: root.appendingPathComponent(".git"))
            } else {
                try fm.createDirectory(at: root.appendingPathComponent(".git"), withIntermediateDirectories: true)
            }
            XCTAssertNil(UpdateManager.discoverRepo(from: app), "nightly script is required")
            try Data("#!/bin/sh\n".utf8).write(to: script)
            XCTAssertEqual(UpdateManager.discoverRepo(from: app), root.path)
        }
    }

    /// A validly signed bundle that does not satisfy the running app's
    /// requirement is refused; one that does is accepted.
    func testStagedBundleMustSatisfyTheSigningRequirement() async throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("update-signature-\(UUID().uuidString)")
        let bundle = dir.appendingPathComponent("Fixture.app")
        let macOS = bundle.appendingPathComponent("Contents/MacOS")
        try fm.createDirectory(at: macOS, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: dir) }
        try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: macOS.appendingPathComponent("Fixture"))
        let plist: [String: Any] = ["CFBundleIdentifier": "com.example.update-fixture", "CFBundleExecutable": "Fixture",
                                    "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: bundle.appendingPathComponent("Contents/Info.plist"))
        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--identifier", "com.example.update-fixture", bundle.path]
        try sign.run()
        sign.waitUntilExit()
        XCTAssertEqual(sign.terminationStatus, 0, "ad hoc signing the fixture")

        try await UpdateManager.verifyStagedBundle(bundle, requirement: "identifier \"com.example.update-fixture\"")
        do {
            try await UpdateManager.verifyStagedBundle(bundle,
                requirement: "identifier \"com.example.update-fixture\" and anchor apple generic")
            XCTFail("an ad hoc bundle passed a Developer ID requirement")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("different signing identity"), "\(error)")
            XCTAssertTrue(error.localizedDescription.contains("replace /Applications/Secure Agent.app"), "\(error)")
        }
        // Corrupt code must not be presented as a certificate migration.
        try Data("corrupt executable".utf8).write(to: macOS.appendingPathComponent("Fixture"))
        do {
            try await UpdateManager.verifyStagedBundle(bundle, requirement: "identifier \"com.example.update-fixture\"")
            XCTFail("a damaged bundle passed signature verification")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("code signature is invalid"), "\(error)")
            XCTAssertFalse(error.localizedDescription.contains("replace /Applications"), "\(error)")
        }
        XCTAssertFalse(try UpdateManager.runningDesignatedRequirement().isEmpty)
    }

    func testLastCheckedTextFormatsIdleAndTimestamp() {
        XCTAssertEqual(UpdateManager.lastCheckedText(for: nil), "Not checked yet")
        let sample = Date(timeIntervalSince1970: 1_700_000_000)
        XCTAssertTrue(UpdateManager.lastCheckedText(for: sample).hasPrefix("Last checked "))
    }
}

final class UpdateFeedTests: XCTestCase {
    @MainActor
    func testStableCheckReadsThePublicReleaseFeed() async {
        URLProtocol.registerClass(ReleaseFeedProtocol.self)
        defer { URLProtocol.unregisterClass(ReleaseFeedProtocol.self) }
        let manager = UpdateManager.shared
        let savedChannel = manager.channel
        defer { manager.channel = savedChannel }
        manager.channel = .stable

        await manager.checkNow(currentVersion: "1.8.0")

        XCTAssertEqual(manager.state, .available("v1.9.0"))
        XCTAssertEqual(manager.availableVersion, "v1.9.0")
        XCTAssertNotNil(manager.lastCheckedAt)
    }
}

/// Answers the public release feed with a GitHub release body; every other URL gets 404.
private final class ReleaseFeedProtocol: URLProtocol, @unchecked Sendable {
    static let feedURL = "https://api.github.com/repos/cavi-ai/secure-agent/releases/latest"
    static let release = Data("""
    {"id": 42, "tag_name": "v1.9.0", "name": "v1.9.0", "draft": false, "prerelease": false,
     "html_url": "https://github.com/cavi-ai/secure-agent/releases/tag/v1.9.0",
     "assets": [
       {"id": 7, "name": "SecureAgent-1.9.0.dmg", "size": 1024,
        "browser_download_url": "https://github.com/cavi-ai/secure-agent/releases/download/v1.9.0/SecureAgent-1.9.0.dmg"},
       {"id": 8, "name": "checksums.txt", "size": 64,
        "browser_download_url": "https://github.com/cavi-ai/secure-agent/releases/download/v1.9.0/checksums.txt"}
     ]}
    """.utf8)

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url else { return }
        let isFeed = url.absoluteString == Self.feedURL
        let response = HTTPURLResponse(url: url, statusCode: isFeed ? 200 : 404, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: isFeed ? Self.release : Data())
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}
