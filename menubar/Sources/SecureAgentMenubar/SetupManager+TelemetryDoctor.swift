import AppKit
import Darwin
import Foundation

extension SetupManager {
    // MARK: - Telemetry Doctor

    /// The collector's stderr log (StandardErrorPath in its plist).
    nonisolated static let esHelperLogPath = "/var/log/secure-agent-esd.log"

    /// Collects the Doctor's facts: signatures, the launchd job, the helper's
    /// log tail and the spool on disk (off the main actor), then the daemon's
    /// `/status` and `/doctor`. Publishes each step as it starts. `focus` is
    /// the check a fix is rechecking; nil is a full run.
    func collectTelemetryFacts(focus: String? = nil) async -> TelemetryFacts {
        func step(_ next: DoctorCollectStep) {
            if let focus {
                doctorActivity = .rechecking(checkID: focus, step: next)
            } else {
                doctorActivity = .collecting(next)
            }
        }
        let appPath = appURL.path
        let helperPath = appURL.appendingPathComponent(Self.esCollectorExecutable).path
        let thisCopy = appURL.resolvingSymlinksInPath().path
        let otherCopies = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: AppIdentity.bundleIdentifier)
            .map { $0.resolvingSymlinksInPath().path }
            .filter { $0 != thisCopy }
        step(.signatures)
        let signatures = await Task.detached { () -> (CodeSignature?, CodeSignature?) in
            let app = CodeSignature.parse(Self.capture(["/usr/bin/codesign", "-dv", appPath]))
            let helper = CodeSignature.parse(Self.capture(["/usr/bin/codesign", "-dv", helperPath]))
            return (app, helper)
        }.value
        step(.launchd)
        let staleProbe = esHelperStaleProbe
        let job = await Task.detached { () -> (LaunchdProbe, Bool) in
            let job = Self.esLaunchdJob()
            return (job, staleProbe(job))
        }.value
        step(.spool)
        let spool = await Task.detached { () -> (String?, Date?) in
            let logLine = TelemetryDoctor.lastLine(ofFileAt: Self.esHelperLogPath)
            let mtime = (try? FileManager.default.attributesOfItem(atPath: Self.esSpoolPath))?[.modificationDate] as? Date
            return (logLine, mtime)
        }.value
        step(.daemon)
        let client = daemonClient
        let status = try? await client.fetchStatus()
        let doctor = try? await client.fetchDoctor()
        return TelemetryFacts(
            now: Date(), appSignature: signatures.0, helperSignature: signatures.1,
            plistPresent: esPlistPresent, serviceStatus: esService.status, launchd: job.0,
            helperLogLastLine: spool.0, spoolMtime: spool.1, esService: status?.esService,
            legacyInstalled: fm.fileExists(atPath: Self.legacyESPlistPath), daemonChecks: doctor?.checks,
            locationAllowed: esLocationAllowed, otherCopies: otherCopies, helperStale: job.1)
    }

    /// Runs the Doctor once and publishes its checks.
    public func runDoctor() async {
        guard doctorActivity == .idle else { return }
        await runDoctor(focus: nil, resetWhenDone: true)
    }

    /// `focus` keeps a fix's phase pointed at that check while facts are
    /// collected again. `resetWhenDone` returns the section to idle; Fix all
    /// leaves it up until the batch ends.
    private func runDoctor(focus: String?, resetWhenDone: Bool) async {
        doctorRunning = true
        defer {
            doctorRunning = false
            if resetWhenDone { doctorActivity = .idle }
        }
        if focus == nil {
            doctorActivity = .collecting(.local)
            await Task.yield()
        }
        refreshESState()
        doctorChecks = TelemetryDoctor.evaluate(await collectTelemetryFacts(focus: focus))
    }

    /// Applies one check's fix and re-runs the Doctor. With `waitForUser`, a
    /// fix that needs a System Settings switch polls every 2 s until the check
    /// passes or 5 minutes pass.
    func fixDoctorCheck(_ check: DoctorCheck, waitForUser: Bool) async {
        guard doctorActivity == .idle else { return }
        await performDoctorFix(check, waitForUser: waitForUser)
    }

    private func performDoctorFix(_ check: DoctorCheck, waitForUser: Bool) async {
        guard let fix = check.fix else { return }
        doctorFixing = check.id
        doctorActivity = .fixing(checkID: check.id, fix: fix)
        defer {
            if !doctorFixBatch {
                doctorFixing = nil
                doctorActivity = .idle
            }
        }
        await applyDoctorFix(fix)
        await runDoctor(focus: check.id, resetWhenDone: false)
        guard waitForUser, fix.needsUser else { return }
        let deadline = Date().addingTimeInterval(300)
        while !Task.isCancelled, Date() < deadline,
              doctorChecks.first(where: { $0.id == check.id })?.state != .pass {
            doctorActivity = .waiting(checkID: check.id, fix: fix)
            try? await Task.sleep(nanoseconds: 2_000_000_000)
            guard !Task.isCancelled else { return }
            await runDoctor(focus: check.id, resetWhenDone: false)
        }
    }

    /// Runs every offered fix in check order, each check at most once; later
    /// checks are re-evaluated after each fix.
    public func fixAllDoctorChecks() async {
        guard doctorActivity == .idle else { return }
        doctorFixBatch = true
        defer {
            doctorFixBatch = false
            doctorFixing = nil
            doctorActivity = .idle
        }
        await runDoctor(focus: nil, resetWhenDone: false)
        var tried: Set<String> = []
        while let next = doctorChecks.first(where: { $0.state != .pass && $0.fix != nil && !tried.contains($0.id) }) {
            tried.insert(next.id)
            await performDoctorFix(next, waitForUser: true)
        }
    }

    private func applyDoctorFix(_ fix: DoctorFix) async {
        lastError = nil
        switch fix {
        case .register:
            do { try installESCollector() } catch { report(error) }
        case .reregister:
            await reregisterESService()
        case .openLoginItems:
            openESLoginItems()
        case .openFullDiskAccess:
            openESPermissions()
        case .setAsideSpool:
            do { _ = try TelemetryDoctor.setAsideSpool(spoolPath: Self.esSpoolPath, now: Date()) }
            catch { report(error) }
        case .removeLegacy:
            await removeLegacyESHelper()
        case .openHarnessSetup:
            OnboardingWindowController.shared.show()
        case .restartDaemon:
            DaemonSupervisor.shared.restart()
        case .unregisterOtherCopies:
            await unregisterOtherCopies()
        case .markLossSeen:
            do { try await daemonClient.markLossSeen() } catch { report(error) }
        case .openTraffic:
            SettingsWindowController.shared.show(tab: .traffic)
        }
        refreshESState()
    }

    /// Launch Services' registration tool.
    nonisolated static let lsregisterPath =
        "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister"

    /// Removes every other copy of the app from Launch Services, so the app's
    /// identifier resolves to this copy alone; the copies stay on disk.
    func unregisterOtherCopies() async {
        let thisCopy = appURL.resolvingSymlinksInPath().path
        let others = NSWorkspace.shared.urlsForApplications(withBundleIdentifier: AppIdentity.bundleIdentifier)
            .map { $0.resolvingSymlinksInPath().path }
            .filter { $0 != thisCopy }
        await Task.detached {
            for path in others {
                _ = Self.capture([Self.lsregisterPath, "-u", path])
            }
        }.value
    }

    /// `launchctl print` for the collector's job.
    nonisolated static func esLaunchdJob() -> LaunchdProbe {
        LaunchdProbe.parse(capture(["/bin/launchctl", "print", "system/\(esCollectorLabel)"]))
    }

    /// Whether the job's running process started before the helper at
    /// `helperPath` last changed on disk.
    nonisolated static func esHelperStale(job: LaunchdProbe, helperPath: String) -> Bool {
        guard case let .loaded(_, .some(pid), _) = job else { return false }
        return TelemetryDoctor.helperStale(launchd: job, processStart: processStart(pid: pid),
                                           helperChanged: statusChangeDate(path: helperPath))
    }

    /// The start time of `pid`; nil when no such process.
    nonisolated static func processStart(pid: Int) -> Date? {
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, Int32(pid)]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        guard sysctl(&mib, u_int(mib.count), &info, &size, nil, 0) == 0, size > 0 else { return nil }
        let start = info.kp_proc.p_un.__p_starttime
        return Date(timeIntervalSince1970: TimeInterval(start.tv_sec) + TimeInterval(start.tv_usec) / 1_000_000)
    }

    /// The file's ctime: copies that keep the source mtime still set it.
    nonisolated static func statusChangeDate(path: String) -> Date? {
        var st = stat()
        guard stat(path, &st) == 0 else { return nil }
        return Date(timeIntervalSince1970: TimeInterval(st.st_ctimespec.tv_sec) + TimeInterval(st.st_ctimespec.tv_nsec) / 1_000_000_000)
    }

    /// Runs a read-only tool and returns stdout and stderr together.
    private nonisolated static func capture(_ args: [String]) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
        } catch {
            return ""
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(decoding: data, as: UTF8.self)
    }
}
