import AppKit
import Foundation

/// Observable app state driving the menu-bar popover. Owns the daemon client and
/// the polling loop; the SwiftUI ConsoleView renders from its published values,
/// and the AppDelegate updates the status-bar icon via `onChange`.
@MainActor
public final class AppState: ObservableObject {
    @Published public private(set) var status: StatusResponse? {
        didSet { statusGeneration &+= 1 }
    }
    /// Bumped on every `status` assignment: the identity the session-board
    /// memo keys on.
    private var statusGeneration = 0
    private var sessionRowsMemo: (generation: Int, sort: AgentSort, rows: [AgentRow])?
    /// /posture headline; drives needsAttention. Nil until first fetch.
    @Published public private(set) var posture: PostureModel?
    @Published public private(set) var resources: ResourceSnapshotModel?
    @Published public private(set) var flags: [FlagModel] = []
    @Published public private(set) var incidents: [IncidentReportModel] = []
    @Published public private(set) var connected = false
    @Published public private(set) var lastRefreshedAt: Date?
    @Published public var isPaused = false
    @Published public private(set) var guardRules: [GuardRuleModel] = []
    /// The oldest pending guard decision, surfaced so the popover can show it
    /// inline (the native guard prompt remains the always-on consent path; this is
    /// the glance-and-act affordance when the popover is open).
    @Published public private(set) var pendingGuard: GuardPending?
    @Published public private(set) var guardResult: GuardDecisionResult?
    @Published public private(set) var guardRequestNotice: String?
    /// A termination waiting for the operator's confirmation in the popover.
    /// Both the session card and the notification action route through it.
    @Published public var terminateConfirmation: TerminateTarget?

    public func dismissGuardResult() { guardResult = nil }
    /// Per-rule notification overrides from the daemon (true = always page,
    /// false = never). Layered over notifyDefaultMinSeverity in shouldNotify.
    @Published public private(set) var notifyOverrides: [String: Bool] = [:]
    /// Per-workspace+rule scopes from the daemon — the more specific tier,
    /// matched by path prefix (longest wins). Empty on older daemons.
    @Published public private(set) var notifyScopes: [NotifyScopeModel] = []
    /// The daemon's default notification bar (ships as severity 3 — warnings
    /// queue silently in the popover/console, only criticals page).
    @Published public private(set) var notifyDefaultMinSeverity: Int = 3
    /// Flags the operator asked the advisor to re-read, keyed by flag id with
    /// the request time — the action sheet shows a spinner until the fresh
    /// verdict lands, and an honest failure note when it never does.
    @Published public private(set) var pendingRetriage: [String: Date] = [:]
    /// Transient advisor notice ("verdict updated" / "advisor didn't
    /// answer") — the popover surfaces it; nil when there is nothing to say.
    @Published public private(set) var advisorNotice: String?
    /// Verdict signatures captured when a re-triage is requested, so
    /// "verdict arrived" means CHANGED, not merely present.
    private var retriageBaseline: [String: String] = [:]
    /// Last transport/decode failure, surfaced in the UI. A daemon that answers
    /// with garbage is NOT "Disconnected" — it is up and misbehaving, which the
    /// user must be able to tell apart from a dead daemon.
    @Published public private(set) var lastError: String?
    /// Action error (kill, promote, firewall mode, revoke, console launch) preserved across
    /// immediate background refreshes until cleared by a retry or successful action.
    private var actionError: String?
    /// Failed sections retain last-known values, but never count as fresh.
    @Published public private(set) var staleSections: Set<String> = []
    private let refreshHealth = RefreshHealth()
    public var staleDataWarning: String? { refreshHealth.warning }

    private func refreshSection<T>(_ section: RefreshHealth.Section, _ operation: @MainActor () async throws -> T) async throws -> T {
        defer { staleSections = Set(refreshHealth.staleSections.map(\.rawValue)) }
        return try await refreshHealth.refresh(section, operation)
    }

    /// Called after every state change so the AppDelegate can refresh the icon.
    public var onChange: (() -> Void)?
    /// Called when a severity-3 flag arrives after the baseline — the
    /// AppDelegate flashes the status-item badge so a critical leak attempt
    /// is noticed even when the popover is closed.
    public var onNewCriticalFlag: (() -> Void)?

    private let client: DaemonClientProtocol
    /// Shared client for one-off UI fetches (incident reports) — a fresh
    /// DaemonClient per sheet-open rebuilt nothing but churned allocations
    /// and made the socket path a per-open computation.
    public lazy var uiClient: DaemonClientProtocol = client
    /// Notification sink — a closure so tests can count deliveries instead of
    /// touching UNUserNotificationCenter.
    lazy var notify: (FlagModel) -> Void = { [unowned self] flag in
        NotificationManager.shared.sendNotification(for: flag, trees: self.status?.trees ?? [])
    }
    var notifyResource: (ResourceInterventionNotice) -> Void = { NotificationManager.shared.sendResourceNotification($0) }
    var notifyGuardResolution: (GuardResolutionNotice) -> Void = { NotificationManager.shared.sendGuardResolutionNotification($0) }
    private var notifiedFlagIDs: Set<String> = []
    /// False until the first successful fetch seeds the notification baseline —
    /// without it, launch fires up to 20 banners for days-old flags.
    private var didSeedNotificationBaseline = false
    private struct ResourceNoticeSignature: Equatable {
        let state: String
        let pendingID: String?
        let nextAction: String?
        let lastAction: String?
        let lastError: String?
    }
    private var resourceNoticeBaseline: [String: ResourceNoticeSignature]?
    private var timer: Timer?
    /// Serializes fetch() so a slow daemon can't stack overlapping poll tasks
    /// that complete out of order and regress state.
    private var isFetching = false
    /// Serializes guard polls while paused so a slow daemon can't stack tasks.
    private var isPollingGuard = false
    /// The pending-prompt id currently shown in the guard prompt, so the 1Hz poll
    /// doesn't stack a second dialog on top while one is already up.
    private var promptingID: String?
    /// The request shown in the native alert right now, if any.
    private var nativePromptID: String?
    /// Shows the native guard prompt and awaits its answer; tests replace it.
    var runGuardPrompt: @MainActor (GuardPromptContent) async -> GuardPromptChoice = { await GuardPromptPanel.present($0) }
    /// Closes the native guard prompt without an answer.
    var withdrawGuardAlert: () -> Void = { GuardPromptPanel.withdrawShown() }
    private var deferredGuardID: String?
    private var resolvingGuardIDs: Set<String> = []
    /// SSE push channel. When live, events drive refreshes and the poll timer
    /// drops to a slow status cadence; when the endpoint is missing (old
    /// daemon) or keeps failing, we fall back to the 1Hz poll.
    private var streamTask: Task<Void, Never>?
    private var streamFailureCount = 0
    /// True when the daemon's /events/stream answered 503 (old daemon build):
    /// stay on polling permanently for this session.
    private var streamUnavailable = false
    /// Debounces SSE-driven refreshes (one event per syscall would otherwise
    /// refetch per event).
    private var refreshTask: Task<Void, Never>?
    /// True while /events/stream delivers frames. The poll cadence follows
    /// it, not the order in which the poll and the stream first connected.
    private var streamLive = false
    /// The poll timer's interval while connected: slow while the stream
    /// carries freshness, 1 Hz without it.
    private var connectedPollInterval: TimeInterval { streamLive ? 30.0 : 1.0 }
    /// The interval the poll timer runs at now.
    private(set) var pollInterval: TimeInterval = 0

    public init(client: DaemonClientProtocol = DaemonClient()) {
        self.client = client
    }

    #if DEBUG
    /// Test hook: seed daemon-derived state without a live poll loop (the
    /// tree-grouping tests exercise pure view-data paths).
    func seedForTesting(status: StatusResponse) {
        self.status = status
        self.connected = true
    }

    #if DEBUG
    /// Test hook: seed flags directly (grouping tests).
    func seedFlagsForTesting(_ f: [FlagModel]) {
        self.flags = f
    }

    /// Test hook: seed the /posture headline and a pending guard prompt
    /// (hero tests, render proofs).
    func seedPostureForTesting(_ p: PostureModel?, pendingGuard: GuardPending? = nil) {
        self.posture = p
        self.pendingGuard = pendingGuard
    }

    /// Test hook: age a pending re-triage past its timeout (expiry path).
    func agePendingRetriageForTesting(id: String) {
        pendingRetriage[id] = Date(timeIntervalSinceNow: -120)
    }

    func seedLastRefreshedAtForTesting(_ date: Date?) {
        lastRefreshedAt = date
    }
    #endif
    #endif

    public func start() {
        fetch()
        scheduleTimer(connectedPollInterval)
        startEventStream()
    }

    // MARK: - Event stream (SSE push)

    /// Opens /events/stream and lets events drive refreshes. Reconnect policy:
    /// capped exponential backoff with jitter; a 503 (endpoint not enabled —
    /// old daemon) switches permanently to polling for this session; repeated
    /// transport failures keep the poll timer at its fast cadence as fallback.
    private func startEventStream() {
        streamTask?.cancel()
        streamTask = Task { [weak self] in
            var backoff: UInt64 = 1_000_000_000 // 1s
            while !Task.isCancelled {
                guard let (client, unavailable) = self.map({ ($0.client, $0.streamUnavailable) }),
                      !unavailable else { return }
                do {
                    try await client.streamEvents { [weak self] frame in
                        Task { @MainActor [weak self] in
                            self?.handleStreamEvent(frame)
                        }
                    }
                    // Stream ended without error: treat as a failure and retry.
                    throw DaemonClientError.transport("stream ended")
                } catch is CancellationError {
                    return
                } catch let DaemonClientError.http(code) where code == 503 {
                    self?.streamUnavailable = true
                    return // old daemon: polling carries the session
                } catch {
                    guard !Task.isCancelled else { return }
                    let sleepNanos: UInt64? = self.map { state in
                        if state.streamLive {
                            backoff = 1_000_000_000
                        }
                        state.streamDidFail()
                        let delay = backoff
                        // ±20% jitter so reconnects don't phase-lock.
                        let jitter = UInt64.random(in: 0...(delay / 5 + 1))
                        backoff = min(delay * 2 + jitter, 30_000_000_000)
                        return delay
                    }
                    guard let sleepNanos else { return }
                    try? await Task.sleep(nanoseconds: sleepNanos)
                }
            }
        }
    }

    func handleStreamEvent(_ frame: SSEFrame) {
        streamFailureCount = 0
        // The stream being alive at all is proof of daemon liveness. When it
        // goes live the poll slows to an uptime check, whether or not the poll
        // connected first. On reconnect, pull full state once (events seen
        // while disconnected are not replayed — the refetch closes the gap).
        if !streamLive || !connected {
            streamLive = true
            scheduleTimer(connectedPollInterval)
            if !connected {
                connected = true
                fetch()
            }
        }
        if frame.event == "guard-resolved",
           let resolved = GuardResolvedEvent.parse(from: frame.data),
           let notice = resolved.rejectionNotice {
            notifyGuardResolution(notice)
        }
        let need = Self.streamRefresh(for: frame.event)
        guard !need.isEmpty else { return }
        // Instant path: a waiting user decision must not wait for a poll.
        scheduleLightRefresh(need, immediately: need.contains(.guardPending))
    }

    /// What one SSE frame makes the popover refetch.
    struct StreamRefresh: OptionSet, Sendable {
        let rawValue: Int
        static let flags = StreamRefresh(rawValue: 1)
        static let posture = StreamRefresh(rawValue: 2)
        static let guardPending = StreamRefresh(rawValue: 4)
    }

    /// Frame names the daemon writes on the menu bar's filtered stream
    /// (`event: <type>`, DaemonClient.streamTypes); every other delta type
    /// stays on the daemon:
    ///   ready          — opens the stream: marks it live, no refetch
    ///   flag           — a new flag: flags + posture
    ///   posture        — posture state or count changed: flags + posture
    ///   guard-prompt   — a guard decision is waiting: flags + guard pending
    ///   guard-resolved — a guard decision was made: flags + guard pending
    static func streamRefresh(for event: String) -> StreamRefresh {
        switch event {
        case "flag", "posture": return [.flags, .posture]
        case "guard-prompt", "guard-resolved": return [.flags, .guardPending]
        default: return []
        }
    }

    /// Debounce for flag/posture frames: one refetch per burst.
    var streamDebounceNanos: UInt64 = 400_000_000
    private var pendingStreamRefresh: StreamRefresh = []

    /// Debounced partial refresh of what the frames asked for (status/uptime
    /// stay on the slow poll — they change on a seconds scale, not per event).
    private func scheduleLightRefresh(_ need: StreamRefresh, immediately: Bool) {
        pendingStreamRefresh.formUnion(need)
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            if !immediately, let delay = self?.streamDebounceNanos, delay > 0 {
                try? await Task.sleep(nanoseconds: delay)
            }
            guard !Task.isCancelled, let self else { return }
            let need = self.isPaused ? self.pendingStreamRefresh.intersection([.guardPending]) : self.pendingStreamRefresh
            self.pendingStreamRefresh = []
            guard !need.isEmpty else { return }
            await self.lightRefresh(need)
        }
    }

    func lightRefresh(_ need: StreamRefresh) async {
        var changed = false
		let previouslyStale = staleSections
		defer {
			if previouslyStale != staleSections {
				lastError = staleDataWarning ?? actionError
				onChange?()
			}
		}
        do {
            if need.contains(.flags),
               let fetched = try? await refreshSection(.findings, { try await client.fetchFlags(limit: 20) }) {
                reconcilePendingRetriage(flags: fetched)
                if Self.flagsSignature(fetched) != Self.flagsSignature(flags) {
                    flags = fetched
                    processNewFlags(fetched)
                    changed = true
                }
            }
            if need.contains(.posture),
               let p = try? await refreshSection(.posture, { try await client.fetchPosture() }), p != posture {
                posture = p
                changed = true
            }
            if changed {
                lastRefreshedAt = Date()
                onChange?()
            }
            if need.contains(.guardPending) {
                let pending = try await refreshSection(.guardDecisions) { try await client.fetchGuardPending() }
                presentGuardPromptIfNeeded(pending)
            }
        } catch {
            if changed {
                lastRefreshedAt = Date()
                onChange?()
            }
            // Retain data; the failed section stays visibly stale until its
			// next successful stream refresh or poll.
        }
    }

    /// Refresh when review, evidence, risk or advice changes for the same ID.
    struct FlagSignature: Equatable {
        let id: String
        let acknowledged: Bool
        let dispositionState: String
        let assessment: FindingAssessmentModel?
    }

    static func flagsSignature(_ flags: [FlagModel]) -> [FlagSignature] {
        flags.map {
            FlagSignature(
                id: $0.id,
                acknowledged: $0.acknowledged == true,
                dispositionState: $0.explain?.disposition.state ?? "",
                assessment: $0.explain?.assessment
            )
        }
    }

    /// The stream dropped: until it delivers again, the poll at its connected
    /// 1 Hz cadence (5 s while disconnected) covers freshness.
    func streamDidFail() {
        streamFailureCount += 1
        guard streamLive else { return }
        streamLive = false
        if connected { scheduleTimer(connectedPollInterval) }
    }

    private func scheduleTimer(_ interval: TimeInterval) {
        pollInterval = interval
        timer?.invalidate()
        // Common modes: polling continues while a menu or sheet tracks events.
        let next = Timer(timeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.fetch() }
        }
        RunLoop.main.add(next, forMode: .common)
        timer = next
    }

    public func fetch() {
        if isPaused {
            // Paused silences alerting, NOT consent: a pending guard decision
            // is an agent blocked mid-tool-call. Service it even while paused.
            presentGuardPromptFromPoll()
            return
        }
        guard !isFetching else { return }
        isFetching = true
        Task { await performFetch() }
    }

    /// While paused the full poll is gated off, but a pending guard decision is
    /// an agent blocked mid-tool-call — consent must keep flowing even when
    /// alerts are silenced.
    private func presentGuardPromptFromPoll() {
        guard !isFetching, !isPollingGuard else { return }
        isPollingGuard = true
        Task { [weak self] in
            defer { self?.isPollingGuard = false }
            guard let client = self?.client else { return }
            do {
                let pending = try await client.fetchGuardPending()
                self?.presentGuardPromptIfNeeded(pending)
            } catch {
                // The resume fetch re-surfaces transport problems; while paused
                // only the consent path needs to stay alive.
            }
        }
    }

    /// A single timeout is ambiguous (slow join vs. dead daemon) and a flap
    /// to "Disconnected" on one slow poll makes the UI lie. Require two
    /// consecutive transport failures before declaring disconnection; each
    /// transport error still surfaces via lastError for honesty.
    private var transportFailureStreak = 0

    private func captureResult<T>(_ op: () async throws -> T) async -> Result<T, Error> {
        do { return .success(try await op()) }
        catch { return .failure(error) }
    }

    /// The fetch core, awaitable — tests drive this directly; the timer/SSE
    /// paths use fetch() (fire-and-forget, serialized via isFetching).
    func performFetch() async {
        defer { self.isFetching = false }
        do {
            async let statusRes = captureResult { try await client.fetchStatus() }
            async let flagsRes = captureResult { try await client.fetchFlags(limit: 20) }
            async let incidentsRes = captureResult { try await client.fetchIncidents(limit: 10) }
            async let postureRes = captureResult { try await client.fetchPosture() }
            async let rulesRes = captureResult { try await client.fetchGuardRules() }
            async let notifyRes = captureResult { try await client.fetchNotifyRules() }
            async let resourcesRes = captureResult { try await client.fetchResources() }
            let (stR, flR, inR, poR, ruR, noR, reR) = await (
                statusRes, flagsRes, incidentsRes, postureRes, rulesRes, notifyRes, resourcesRes
            )
            let status = try await refreshSection(.status) { try stR.get() }
            let flags = try await refreshSection(.findings) { try flR.get() }
            let incidents = try? await refreshSection(.incidents) { try inR.get() }
            let posture = try? await refreshSection(.posture) { try poR.get() }
            let guardRules = try? await refreshSection(.guardRules) { try ruR.get() }
            let notifyCfg = try? await refreshSection(.notifications) { try noR.get() }
            let resources = try? await refreshSection(.resources) { try reR.get() }
            // A pause requested mid-flight must not be overwritten by
            // results that were already in transit.
            guard !self.isPaused else { return }
            let wasDisconnected = !self.connected
            self.status = status
            if let posture { self.posture = posture }
			if let resources {
				self.processResourceTransitions(resources)
				self.resources = resources
			}
            self.flags = flags
            if let incidents { self.incidents = incidents }
            if let guardRules { self.guardRules = guardRules }
            if let notifyCfg {
				self.notifyOverrides = notifyCfg.overrides
				self.notifyScopes = notifyCfg.scopes ?? []
				self.notifyDefaultMinSeverity = notifyCfg.defaultMinSeverity
			}
            self.reconcilePendingRetriage(flags: flags)
            self.connected = true
            self.lastRefreshedAt = Date()
            self.lastError = staleDataWarning ?? actionError
            self.transportFailureStreak = 0
            if wasDisconnected { self.scheduleTimer(self.connectedPollInterval) }
            self.processNewFlags(flags)
            // Withdraw banners for flags the operator already dealt with —
            // dismissed in either UI, muted, or retro-acknowledged daemon-
            // side all converge to `acknowledged`. Notification Center tracks
            // live posture; it must not pile up grey history for handled
            // alerts.
            NotificationManager.shared.reconcileDeliveredNotifications(
                acknowledgedIDs: Set(flags.filter { $0.acknowledged == true }.map(\.id)))
            self.onChange?()
            Task { await self.maybeSendWeeklyDigest() }
            // Guard pending is decoded STRICTLY: a malformed response that
            // silently became [] would suppress the Allow/Deny prompt — a
            // fail-open on the security-critical path.
            let prevError = self.lastError
            let prevStale = self.staleSections
            let prevGuardID = self.pendingGuard?.id
            do {
                let pending = try await refreshSection(.guardDecisions) { try await client.fetchGuardPending() }
                self.lastError = staleDataWarning ?? actionError
                // Presented last; the alert itself runs in its own task.
                // Service pending consent even if pause flipped mid-flight.
                self.presentGuardPromptIfNeeded(pending)
                if self.lastError != prevError || self.staleSections != prevStale || self.pendingGuard?.id != prevGuardID {
                    self.onChange?()
                }
            } catch {
                self.lastError = "guard check failed: \(error.localizedDescription)"
                self.onChange?()
            }
        } catch let DaemonClientError.decode(msg) {
            // Daemon answered but spoke garbage: still connected, but say so.
            self.lastError = "decode error: \(msg)"
            self.onChange?()
        } catch {
            let wasConnected = self.connected
            self.transportFailureStreak += 1
            // Two consecutive transport failures: the daemon is really gone.
            // One timeout on a slow status join is NOT disconnection — the
            // daemon may be perfectly healthy (smoke test: 400 live pids
            // made /status take 2–4s, past the old 3s timeout, with zero
            // wrong answers).
            guard self.transportFailureStreak >= 2 else {
                self.lastError = error.localizedDescription
                self.onChange?()
                return
            }
            self.connected = false
            // Drop ALL daemon-derived state: stale flags/incidents driving
            // the icon and console while the header says "Disconnected" is
            // how a user kills the wrong process. posture and pendingGuard
            // are included — otherwise needsAttention can keep the critical
            // icon lit, and the popover can keep exposing a guard mutation
            // button, while disconnected.
            self.status = nil
            self.resources = nil
            self.flags = []
            self.incidents = []
            self.guardRules = []
            self.posture = nil
            self.pendingGuard = nil
            self.inPlaceAction = nil
            self.terminateConfirmation = nil
            self.lastError = error.localizedDescription
            if wasConnected { self.scheduleTimer(5.0) }
            self.onChange?()
        }
    }

    /// The notification decision for one flag. Strongest tier first:
    /// per-workspace+rule scope, then per-rule override, then the daemon's
    /// default severity bar. Severity-1 informational flags (routine
    /// keychain-db opens) are silent unless the operator opts in.
    public func shouldNotify(for flag: FlagModel) -> Bool {
        guard flag.acknowledged != true else { return false }
        if let scoped = workspaceScopeNotify(for: flag) { return scoped }
        if let override = notifyOverrides[flag.rule] { return override }
        return flag.assessmentSeverity >= notifyDefaultMinSeverity
    }

    /// Longest-matching workspace scope for this flag's rule, if any. Prefix
    /// match: a scope on /repo covers /repo and anything beneath it.
    private func workspaceScopeNotify(for flag: FlagModel) -> Bool? {
        guard let ws = flag.workspace, !ws.isEmpty else { return nil }
        let clean = ws.hasSuffix("/") ? String(ws.dropLast()) : ws
        var best: (len: Int, notify: Bool)?
        for s in notifyScopes where s.rule == flag.rule {
            let scope = s.workspace.hasSuffix("/") ? String(s.workspace.dropLast()) : s.workspace
            guard clean == scope || clean.hasPrefix(scope + "/") else { continue }
            if best == nil || scope.count > best!.len {
                best = (scope.count, s.notify)
            }
        }
        return best?.notify
    }

    /// Set or clear one rule's notification override (nil = back to default).
    /// Applied locally on success so the change feels instant; the next poll
    /// re-reads the daemon's store regardless.
    public func setNotifyOverride(rule: String, notify: Bool?) async {
        do {
            try await uiClient.setNotifyRule(rule: rule, notify: notify)
            if let notify {
                notifyOverrides[rule] = notify
            } else {
                notifyOverrides.removeValue(forKey: rule)
            }
            onChange?()
        } catch {
            reportLocalError("notification rule update failed: \(error.localizedDescription)")
        }
    }

    /// The advisor's live health straight from /status — nil on older
    /// daemons (treated as "unknown", not "offline").
    public var advisorHealth: AdvisorHealthModel? { status?.advisorHealth }

    /// Re-triage with honest feedback: mark the flag pending immediately so
    /// the sheet shows work-in-progress; the poll loop clears the marker when
    /// the fresh verdict arrives, or expires it with an explanation when the
    /// advisor never answers (model server down — the dead-button complaint).
    public func retriageFlagWithFeedback(_ flag: FlagModel) async {
        do {
            try await uiClient.retriageFlag(id: flag.id)
            retriageBaseline[flag.id] = Self.advisorSignature(flag.advisor)
            pendingRetriage[flag.id] = Date()
            onChange?()
        } catch {
            reportLocalError("advisor re-run failed: \(error.localizedDescription)")
        }
    }

    /// Clear the transient advisor notice (manual dismiss, or the auto-clear
    /// timer — the `matching` guard keeps a newer notice from being eaten by
    /// an older notice's timer).
    public func clearAdvisorNotice(matching: String? = nil) {
        if let matching, advisorNotice != matching { return }
        advisorNotice = nil
        onChange?()
    }

    /// Dismiss ONE flag (acknowledge): it stops counting as needing action
    /// without suppressing the class. Applied locally so the row leaves the
    /// list immediately; the daemon's store is the source of truth on the
    /// next poll.
    public func dismissFlag(_ flag: FlagModel) async {
        do {
            try await uiClient.acknowledgeFlag(id: flag.id)
            flags = flags.map { $0.id == flag.id ? $0.acknowledgedCopy() : $0 }
            onChange?()
        } catch {
            reportLocalError("dismiss failed: \(error.localizedDescription)")
        }
    }

    /// How long a re-triage stays "pending" before we call it unanswered.
    private static let retriageTimeout: TimeInterval = 90

    private static func advisorSignature(_ v: AdvisorVerdictModel?) -> String {
        guard let v else { return "" }
        return "\(v.createdAt ?? "")|\(v.assessment ?? "")|\(v.suggestedAction ?? "")|\(v.rationale)"
    }

    private func reconcilePendingRetriage(flags: [FlagModel]) {
        guard !pendingRetriage.isEmpty else { return }
        var changed = false
        for (id, requestedAt) in pendingRetriage {
            let current = flags.first(where: { $0.id == id })
            let landed = current != nil && Self.advisorSignature(current?.advisor) != (retriageBaseline[id] ?? "")
            if landed {
                pendingRetriage.removeValue(forKey: id)
                retriageBaseline.removeValue(forKey: id)
                advisorNotice = "Advisor verdict updated for \(current?.rule ?? "the flag")"
                changed = true
            } else if Date().timeIntervalSince(requestedAt) > Self.retriageTimeout,
                      advisorHealth?.isReviewing(flagID: id) != true {
                pendingRetriage.removeValue(forKey: id)
                retriageBaseline.removeValue(forKey: id)
                let offline = advisorHealth?.circuitOpen == true
                advisorNotice = offline
                    ? "Advisor is offline (circuit open) — check the local model server in Settings → Secure Agent"
                    : "Advisor hasn't returned a new verdict — check its current status"
                changed = true
            }
        }
        if changed { onChange?() }
    }

    private func processNewFlags(_ flags: [FlagModel]) {
        if !didSeedNotificationBaseline {
            // First fetch after launch is a baseline, not news: every flag in
            // it may be days old. Notify only for ids that appear afterwards.
            notifiedFlagIDs.formUnion(flags.map(\.id))
            didSeedNotificationBaseline = true
            return
        }
        var sawCritical = false
        for flag in flags where shouldNotify(for: flag) {
            if notifiedFlagIDs.insert(flag.id).inserted {
                notify(flag)
                if flag.assessmentSeverity >= 3 { sawCritical = true }
            }
        }
        if sawCritical { onNewCriticalFlag?() }
        // Bound the dedupe set: it only ever inserts otherwise.
        if notifiedFlagIDs.count > 500 {
            let live = Set(flags.map(\.id))
            notifiedFlagIDs.formIntersection(live)
        }
    }

    private func processResourceTransitions(_ resources: ResourceSnapshotModel?) {
        guard let sessions = resources?.sessions else { return }
        let current = Dictionary(sessions.map { session in
            let control = session.control
            return (session.key, ResourceNoticeSignature(state: control?.state ?? "healthy",
                                                         pendingID: control?.pendingID,
                                                         nextAction: control?.nextAction,
                                                         lastAction: control?.lastAction,
                                                         lastError: control?.lastError))
        }, uniquingKeysWith: { _, latest in latest })
        guard let previous = resourceNoticeBaseline else {
            resourceNoticeBaseline = current
			for session in sessions {
				guard let signature = current[session.key], signature.pendingID != nil || signature.lastError != nil else { continue }
				notifyResource(ResourceInterventionNotice(sessionKey: session.key, sessionName: session.name,
													  state: signature.state,
													  action: signature.pendingID == nil ? signature.lastAction : signature.nextAction,
													  error: signature.lastError))
			}
            return
        }
        for session in sessions {
            guard let signature = current[session.key], previous[session.key] != signature else { continue }
            let actionable = signature.pendingID != nil || signature.lastAction != nil || signature.lastError != nil
                || signature.state == "grace" || signature.state == "over-budget"
            if actionable {
                notifyResource(ResourceInterventionNotice(sessionKey: session.key, sessionName: session.name,
                                                          state: signature.state,
                                                          action: signature.pendingID == nil ? signature.lastAction : signature.nextAction,
                                                          error: signature.lastError))
            }
        }
        resourceNoticeBaseline = current
    }

    /// Cancel the stream, debounce task, and poll timer (app quit path).
    public func stop() {
        streamTask?.cancel()
        refreshTask?.cancel()
        timer?.invalidate()
        timer = nil
        if nativePromptID != nil || promptingID != nil {
            nativePromptID = nil
            promptingID = nil
            withdrawGuardAlert()
        }
    }

    // MARK: - Weekly digest

    /// The scheduled proof the app is working: Monday 09:00, a one-line
    /// rollup of the week. Computed from rollups + audit + status, sent via
    /// the same notify-channel pattern as flag alerts (testable closure).
    var sendDigest: (String) -> Void = { NotificationManager.shared.sendWeeklyDigest($0) }

    /// Monday 09:00 local (± the poll window), once per ISO week.
    static func shouldSendWeeklyDigest(now: Date, lastSentWeek: String?, calendar: Calendar = .current) -> Bool {
        let week = calendar.component(.weekOfYear, from: now)
        let year = calendar.component(.yearForWeekOfYear, from: now)
        let key = "\(year)-W\(week)"
        guard key != lastSentWeek else { return false }
        guard calendar.component(.weekday, from: now) == 2, // Monday
              calendar.component(.hour, from: now) == 9 else { return false }
        return true
    }

    static func currentWeekKey(now: Date, calendar: Calendar = .current) -> String {
        "\(calendar.component(.yearForWeekOfYear, from: now))-W\(calendar.component(.weekOfYear, from: now))"
    }

    /// The one-line digest. Counts only — nothing posture-sensitive.
    static func weeklyDigestText(flags7d: Int, blockedLeaks: Int, approvals: Int, openIncidents: Int) -> String {
        let flag = flags7d == 1 ? "flag" : "flags"
        let leak = blockedLeaks == 1 ? "blocked leak" : "blocked leaks"
        let approval = approvals == 1 ? "allowlist approval" : "allowlist approvals"
        let incident = openIncidents == 1 ? "open incident" : "open incidents"
        return "\(flags7d) \(flag) · \(blockedLeaks) \(leak) · \(approvals) \(approval) · \(openIncidents) \(incident)"
    }

    private var lastDigestWeekKey: String?

    /// Called from performFetch after a successful status update: if it's
    /// Monday 09:00 and the digest hasn't gone out this ISO week, send it.
    func maybeSendWeeklyDigest(now: Date = Date()) async {
        let defaults = AppPreferences.shared
        let weekKey = Self.currentWeekKey(now: now)
        let lastKey = defaults.string(forKey: "weeklyDigestLastWeek")
        guard Self.shouldSendWeeklyDigest(now: now, lastSentWeek: lastKey), lastDigestWeekKey != weekKey else { return }
        lastDigestWeekKey = weekKey
        defaults.set(weekKey, forKey: "weeklyDigestLastWeek")

        let rollup = (try? await client.fetchRollup(hours: 168)) ?? []
        var flags7d = 0
        for p in rollup where p.kind.hasPrefix("flag:") { flags7d += p.count }
        let blocked = (status?.firewallStats ?? [:]).values.reduce(0) { $0 + $1.blocked }
        let weekAgo = now.addingTimeInterval(-7 * 86400)
        let approvals = ((try? await client.fetchAudit(limit: 50)) ?? []).filter {
            $0.action == "allowlist-add" && (EventTime.parse($0.ts) ?? .distantPast) > weekAgo
        }.count
        let openIncidents = unresolvedIncidents.count
        sendDigest(Self.weeklyDigestText(flags7d: flags7d, blockedLeaks: blocked, approvals: approvals, openIncidents: openIncidents))
    }

    // MARK: - Actions

    /// Surfaces a local (non-daemon) failure in the same banner as daemon
    /// errors — e.g. the guard-modes.json write failing.
    public func reportLocalError(_ message: String) {
        actionError = message
        lastError = staleDataWarning ?? actionError
        onChange?()
    }

    public func refresh() {
        actionError = nil
        fetch()
    }

    public func togglePause() {
        let wasPaused = isPaused
        isPaused.toggle()
        if wasPaused {
            // Flags that queued while paused are baseline, not news: without
            // re-seeding, resume storms the user with every banner that
            // accrued during the break.
            didSeedNotificationBaseline = false
            notifiedFlagIDs.formUnion(flags.map(\.id))
            fetch()
        }
        onChange?()
    }

    /// Ask for confirmation before terminating. Ignored while disconnected:
    /// the PID came from state that is no longer live.
    public func requestTerminate(_ target: TerminateTarget) {
        guard connected, terminateConfirmation == nil, !target.startedAt.isEmpty else { return }
        terminateConfirmation = target
    }

    /// The operator confirmed: terminate with the start time, so the daemon
    /// refuses a PID that now names a different process.
    public func confirmTerminate(_ target: TerminateTarget) {
        guard connected, terminateConfirmation == target else { return }
        terminateConfirmation = nil
        kill(pid: target.pid, startedAt: target.startedAt)
    }

    public func kill(pid: Int32, startedAt: String? = nil) {
        Task {
            do {
                let ok = try await client.killProcess(pid: pid, startedAt: startedAt)
                if !ok {
                    let msg = "kill of pid \(pid) was refused by the daemon"
                    self.actionError = msg
                    self.lastError = self.staleDataWarning ?? msg
                    self.onChange?()
                } else {
                    self.actionError = nil
                }
            } catch {
                let msg = "kill failed: \(error.localizedDescription)"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
            self.fetch()
        }
    }

    public func promote(rule: String) {
        Task {
            do {
                try await client.setFirewallMode(rule: rule, mode: "block")
                self.actionError = nil
            } catch {
                // A refused promote must be visible: the user believes the
                // rule now blocks, and it silently still only monitors.
                let msg = "could not block \(rule): \(error.localizedDescription)"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
            self.fetch()
        }
    }

    /// Settings screen: full mode control (monitor ↔ block), not just promote.
    public func setFirewallMode(rule: String, mode: String) {
        Task {
            do {
                try await client.setFirewallMode(rule: rule, mode: mode)
                self.actionError = nil
            } catch {
                let msg = "could not set \(rule) to \(mode): \(error.localizedDescription)"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
            self.fetch()
        }
    }

    /// Settings bulk action: one mode for every listed rule, one refresh after.
    /// A refused rule is named so a partial switch is never silent.
    public func setFirewallMode(rules: [String], mode: String) async {
        var failed: [String] = []
        for rule in rules {
            do {
                try await client.setFirewallMode(rule: rule, mode: mode)
            } catch {
                failed.append(rule)
            }
        }
        if !failed.isEmpty {
            let msg = "could not set \(failed.joined(separator: ", ")) to \(mode)"
            actionError = msg
            lastError = staleDataWarning ?? msg
            onChange?()
        } else {
            actionError = nil
            lastError = staleDataWarning
            onChange?()
        }
        fetch()
    }

    public func revokeGuardRule(agent: String, ruleID: String) {
        Task {
            do {
                try await client.deleteGuardRule(agent: agent, ruleID: ruleID)
                self.actionError = nil
            } catch {
                // Revoking re-enables prompting for that path — a silently
                // dropped revoke means the user thinks they'll be re-asked
                // and they won't be.
                let msg = "could not revoke \(ruleID): \(error.localizedDescription)"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
            self.fetch()
        }
    }

    /// Shows one native prompt for the oldest pending guard decision, deduping
    /// by id so the 1Hz poll doesn't stack a dialog on top of an open one.
    private func presentGuardPromptIfNeeded(_ pending: [GuardPending]) {
        // A request answered elsewhere (console, popover) or expired leaves
        // the list: its alert is withdrawn instead of staying up stale.
        if let shown = nativePromptID, !pending.contains(where: { $0.id == shown }) {
            nativePromptID = nil
            if promptingID == shown { promptingID = nil }
            withdrawGuardAlert()
        }
        // Keep the glanceable copy current even when the native alert is
        // already up (or suppressed by the test hook).
        self.pendingGuard = pending.first
        if let deferredGuardID, !pending.contains(where: { $0.id == deferredGuardID }) { self.deferredGuardID = nil }
        guard promptingID == nil, let p = pending.first, p.id != deferredGuardID else { return }
        guardRequestNotice = nil
        promptingID = p.id
        #if DEBUG
        // Test hook: tests assert on the dedupe id to prove the prompt path
        // went live without showing a window.
        if testHookSkipPromptDialog { nativePromptID = p.id; return }
        #endif
        // The prompt is awaited in its own task: the fetch that found the
        // request returns, and polling and the stream keep running while it
        // is up, so a request answered elsewhere withdraws it.
        Task { @MainActor [weak self] in await self?.showGuardAlert(p) }
    }

    private func showGuardAlert(_ p: GuardPending, selecting selected: GuardScopeChoice? = nil) async {
        guard promptingID == p.id else { return } // withdrawn before it was shown
        let inspectUnavailable = p.sessionID?.isEmpty == false ? dashboardUnavailableReason : "Session identity unavailable"
        // NSApp.activate can steal focus right as the prompt appears; the
        // prompt binds Return and Escape to Deny, never to an approval.
        NSApp?.activate(ignoringOtherApps: true)
        nativePromptID = p.id
        let choice = await runGuardPrompt(GuardPromptContent(pending: p, inspectUnavailableReason: inspectUnavailable, selected: selected))
        if nativePromptID == p.id { nativePromptID = nil }
        // Withdrawn while shown: nothing to answer or remember.
        if choice == .withdrawn { return }
        deferredGuardID = p.id
        promptingID = nil
        let decision: GuardResolveRequest
        switch choice {
        case .inspect:
            inspectPendingGuard(id: p.id)
            return
        case .allowOnce: decision = .init(id: p.id, verdict: "allow", scope: "once")
        case .allow(let scope): decision = .init(id: p.id, verdict: "allow", scope: scope.kind, expiry: scope.expiry, category: scope.coversKind)
        case .deny, .withdrawn: decision = .init(id: p.id, verdict: "deny", scope: "once")
        }
        // The duration chosen in the prompt is the consent; nothing asks again.
        await submitGuardAnswer(decision)
    }

    /// True when the app is showing a guard prompt — one at a time.
    public var promptingIDForTesting: String? { promptingID }
    var isFetchingForTesting: Bool { isFetching }

    /// Opening the exact recorded session leaves the request and its deadline unchanged.
    func inspectPendingGuard(id: String, open: ((ConsoleDestination) -> Void)? = nil) {
        guard let p = pendingGuard, p.id == id, let session = p.sessionID, !session.isEmpty else { return }
        deferredGuardID = id
        if let open { open(.session(session)) }
        else { openDashboard(destination: .session(session)) }
    }

    /// Answers the pending request. Session and timed access are granted from
    /// the guard prompt: a scope chosen elsewhere opens it with that duration
    /// selected, and the prompt's answer is submitted.
    public func resolvePendingGuard(id: String? = nil, verdict: String, scope: String, expiry: String? = nil, category: Bool = false) async {
        guard let p = pendingGuard, id == nil || p.id == id, !resolvingGuardIDs.contains(p.id) else { return }
        guard ["allow", "deny"].contains(verdict), scope == "once" || verdict == "allow" else { return }
        if scope != "once" {
            guard promptingID == nil, p.grantTerms(scope: scope, expiry: expiry, category: category) != nil,
                  let selected = p.availableScopes?.first(where: { $0.kind == scope && $0.expiry == expiry && $0.coversKind == category }) else { return }
            promptingID = p.id
            await showGuardAlert(p, selecting: selected)
            return
        }
        await submitGuardAnswer(GuardResolveRequest(id: p.id, verdict: verdict, scope: scope))
    }

    private func submitGuardAnswer(_ decision: GuardResolveRequest) async {
        guard let p = pendingGuard, p.id == decision.id, !resolvingGuardIDs.contains(p.id) else { return }
        guardRequestNotice = nil
        guardResult = nil
        resolvingGuardIDs.insert(p.id)
        promptingID = p.id
        deferredGuardID = p.id
        defer { resolvingGuardIDs.remove(p.id); promptingID = nil; fetch() }
        let current: [GuardPending]
        do {
            current = try await uiClient.fetchGuardPending()
        } catch {
            guardResult = nil
            guardRequestNotice = "Pending requests unavailable. No answer was submitted. Refresh before trying again."
            return
        }
        guard current.contains(where: { $0.id == p.id }) else {
            guardRequestNotice = "Request no longer pending. No answer was submitted."
            return
        }
        guard pendingGuard?.id == p.id else {
            guardRequestNotice = "Request selection changed. No answer was submitted."
            return
        }
        do {
            let receipt = try await uiClient.resolveGuard(decision)
            guardResult = GuardDecisionResult(request: decision, receipt: receipt, sessionID: receipt?.sessionID ?? p.sessionID, unconfirmed: false)
        } catch {
            guardResult = GuardDecisionResult(request: decision, receipt: nil, sessionID: p.sessionID, unconfirmed: true)
        }
    }

    /// Test hook: skip the guard prompt window while still proving the prompt
    /// path claimed the pending id.
    var testHookSkipPromptDialog = false

    // MARK: - Guard prompt language

    /// Plain-language headline: what is this file, and who wants it.
    static func guardPromptHeadline(_ p: GuardPending) -> String {
        if p.ruleID == "untrusted-egress" {
            return "\(p.agent.capitalized) wants to send data out after reading untrusted content"
        }
        return "\(p.agent.capitalized) requests \(p.tool) access"
    }

    /// Detail line: the concrete file, why it matters, what is being asked.
    static func guardPromptDetail(_ p: GuardPending) -> String {
        p.requestFacts
    }

    /// Why "Open console" is unavailable right now, for tooltip/disabled
    /// states — nil when it can open. A silent no-op button reads as broken.
    public var dashboardUnavailableReason: String? {
        if !connected { return "The daemon is not running" }
        guard let status else { return "The daemon is not running" }
        guard status.proxyEnabled == true else { return "The inspection proxy is off" }
        guard let port = status.proxyPort, port > 0 else { return "The console port is not open" }
        return nil
    }

    public func openDashboard(tab: String? = nil, file: String? = nil) {
        openDashboard(tab: tab, file: file, destination: nil)
    }

    func openDashboard(tab: String? = nil, file: String? = nil, destination: ConsoleDestination?) {
        // The console is served on the proxy's loopback HTTP port (and on the
        // unix API). Only open it when the daemon is connected and the proxy
        // is actually running — a stale port from a dead daemon opens a
        // browser error page.
        guard dashboardUnavailableReason == nil, let port = status?.proxyPort, port > 0 else { return }
        // The console's telemetry endpoints require the console token (a
        // credential agents never hold). Pass it as a fragment; the page
        // lifts it into memory and sends it as a header on every fetch.
        guard let token = try? String(contentsOfFile: NSHomeDirectory() + "/.config/secure-agent/console-token",
                                   encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
              !token.isEmpty else {
            let msg = "The console credential could not be read. Restart Secure Agent and try Open console again."
            actionError = msg
            lastError = staleDataWarning ?? msg
            onChange?()
            return
        }
        actionError = nil
        if let url = ConsoleOpener.dashboardURL(port: port, token: token, tab: tab, file: file, destination: destination) {
            // Focus an already-open console tab instead of spawning a
            // duplicate dead-end tab on every click.
            ConsoleOpener.openOrFocus(url: url, match: ConsoleOpener.tabMatch(port: port))
        }
    }

    private var isReconnectingConsole = false

    /// Re-read daemon status before the handoff, including when the browser
    /// launched the app. This does not enable a proxy the user has turned off.
    func reconnectConsole() async {
        guard !isReconnectingConsole else { return }
        isReconnectingConsole = true
        defer { isReconnectingConsole = false }
        actionError = nil
        lastError = nil
        for attempt in 0..<15 {
            if Task.isCancelled { return }
            do {
                let current = try await client.fetchStatus()
                status = current
                connected = true
                if let reason = dashboardUnavailableReason {
                    actionError = reason
                    lastError = reason
                    onChange?()
                } else {
                    openDashboard()
                }
                return
            } catch {
                if let failure = error as? DaemonClientError, case .transport = failure {
                    // The daemon may still be starting; retry only transport failures.
                } else {
                    let msg = "Console access could not be confirmed: \(error.localizedDescription)"
                    actionError = msg
                    lastError = msg
                    onChange?()
                    return
                }
            }
            if attempt < 14 { try? await Task.sleep(nanoseconds: 500_000_000) }
        }
        connected = false
        let msg = "The daemon is not responding. Open Secure Agent settings to restart it, then try Reconnect again."
        actionError = msg
        lastError = msg
        onChange?()
    }

    @Published public private(set) var isEnablingConsole = false

    /// One-click path out of the "console is off" dead end: flip
    /// proxy_enabled, bounce the daemon (the proxy starts at boot only), wait
    /// for the port, then open. The greyed-out button with a tooltip used to
    /// strand users — the disabled state is now the action.
    public func enableConsoleAndOpen(tab: String? = nil) {
        guard !isEnablingConsole else { return }
        isEnablingConsole = true
        actionError = nil
        onChange?()
        Task {
            defer { self.isEnablingConsole = false; self.onChange?() }
            SetupManager.shared.setProxyEnabled(true)
            // Wait for the OLD daemon to release the socket before
            // respawning, or the new one loses the bind race.
            DaemonSupervisor.shared.stop()
            for _ in 0..<20 { // up to ~5s
                try? await Task.sleep(nanoseconds: 250_000_000)
                if (try? await client.fetchStatus()) == nil { break }
            }
            DaemonSupervisor.shared.restart()
            var up = false
            for _ in 0..<30 { // up to ~15s for the proxy port
                try? await Task.sleep(nanoseconds: 500_000_000)
                if let st = try? await client.fetchStatus(), (st.proxyPort ?? 0) > 0 {
                    up = true
                    break
                }
            }
            if !self.isFetching {
                self.isFetching = true
                await self.performFetch()
            }
            if up {
                openDashboard(tab: tab)
            } else {
                let msg = "The console did not come up — see ~/Library/Logs/secure-agent/daemon-err.log"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
        }
    }

    // MARK: - Derived view data

    public var statusText: String {
        if !connected { return "Disconnected" }
        if let up = status?.uptime, !up.isEmpty { return "Active · uptime \(up)" }
        return "Active"
    }

    // MARK: - Process tree

    public var activeAgents: [AgentSummaryModel] { status?.agents ?? [] }

    /// Tree roots only: the popover lists agents, not their helper processes.
    /// Killing a root kills the tree (the daemon's /kill targets the tree).
    /// Infra roots (IDEs, model servers) are excluded — they are shared
    /// infrastructure, never counted as agents.
    public var agentRoots: [AgentSummaryModel] {
        activeAgents.filter { ($0.rootPid ?? $0.pid) == $0.pid && !$0.isInfra }
    }

    /// Tagged processes that are NOT tree roots — the subagents/helpers a
    /// session spawned. Grouping them under their parent turns "26 claude
    /// rows" into "3 sessions (with children)", which is what a human means
    /// by "how many agents do I have".
    public var childAgents: [AgentSummaryModel] {
        activeAgents.filter { let r = $0.rootPid ?? $0.pid; return r != $0.pid }
    }

    /// One row per tree: the root plus its direct children, sorted by the
    /// user's chosen key. Roots carry the family's aggregate memory so the
    /// list answers "what is this session costing" without expanding it.
    public struct AgentTree: Identifiable {
        public let root: AgentSummaryModel
        public let children: [AgentSummaryModel]
        /// Root RSS + all children (nil when the daemon supplied no RSS).
        public var totalRSSBytes: UInt64? {
            let parts = ([root] + children).compactMap(\.rssBytes)
            guard !parts.isEmpty else { return nil }
            return parts.reduce(0, +)
        }
        public var totalCPUPercent: Double? {
            let parts = ([root] + children).compactMap(\.cpuPercent)
            return parts.isEmpty ? nil : parts.reduce(0, +)
        }
        public var id: String { root.id }
        /// Most recent activity across the family — the tree-level liveness
        /// signal ("this session is working right now").
        public var lastSeenAt: String? {
            ([root] + children).compactMap(\.lastSeenAt).max()
        }
    }

    public enum AgentSort: String, CaseIterable, Sendable {
        case lastActivity
        case created
        case memory
        case impact

        var label: String {
            switch self {
            case .lastActivity: return "Last activity"
            case .created: return "Created"
            case .memory: return "Memory"
            case .impact: return "Impact"
            }
        }
    }

    /// Family membership by root_pid (the daemon's own family grouping —
    /// survives a middle process dying), falling back to ppid on older
    /// daemons that don't send root_pid.
    private func childrenOf(_ root: AgentSummaryModel, from kids: [AgentSummaryModel]) -> [AgentSummaryModel] {
        kids.filter { $0.rootPid == root.pid || ($0.rootPid == nil && $0.ppid == root.pid) }
            .sorted { ($0.startedAt ?? "") < ($1.startedAt ?? "") }
    }

    /// Collectors the supervisor gave up on — surfaced in the popover, since
    /// "eslogger failed permanently" is the reason transcripts would be thin
    /// and silence must not read as healthy.
    public var abandonedCollectors: [HealthModel]? {
        guard let cs = status?.collectors else { return nil }
        let dead = cs.filter { $0.abandoned }
        return dead.isEmpty ? nil : dead
    }

    /// One harness (provider) with its sessions grouped beneath it — the
    /// two-level organization: "my 40 claude/codex/grok-build processes" reads
    /// as 3 harness groups, each expandable to its sessions, each session
    /// expandable to its subagents. Collapsed state is UI-only; the model
    /// just supplies the structure.
    public struct HarnessGroup: Identifiable {
        /// Harness name ("claude", "grok-build", "codex") — the group header.
        public let name: String
        /// Sessions (tree roots) in this harness, with their children.
        public var trees: [(AgentSummaryModel, [AgentSummaryModel])]
        /// Family memory across the whole harness.
        public var totalRSSBytes: UInt64? {
            let parts = trees.flatMap { [$0.0] + $0.1 }.compactMap(\.rssBytes)
            return parts.isEmpty ? nil : parts.reduce(0, +)
        }
        public var totalCPUPercent: Double? {
            let parts = trees.flatMap { [$0.0] + $0.1 }.compactMap(\.cpuPercent)
            return parts.isEmpty ? nil : parts.reduce(0, +)
        }
        public var sessionCount: Int { trees.count }
        public var processCount: Int { trees.reduce(0) { $0 + 1 + $1.1.count } }
        public var lastSeenAt: String? {
            trees.flatMap { [$0.0] + $0.1 }.compactMap(\.lastSeenAt).max()
        }
        public var id: String { name }
    }

    /// Harness groups, sessions inside sorted by the user's key.
    public func harnessGroups(sortedBy sort: AgentSort) -> [HarnessGroup] {
        let kids = childAgents
        var byHarness: [String: [(AgentSummaryModel, [AgentSummaryModel])]] = [:]
        for root in agentRoots {
            let children = childrenOf(root, from: kids)
            byHarness[root.name, default: []].append((root, children))
        }
        var groups: [HarnessGroup] = byHarness.map { name, trees in
            HarnessGroup(name: name, trees: trees)
        }
        for i in groups.indices {
            let t = groups[i].trees
            let sorted: [(AgentSummaryModel, [AgentSummaryModel])]
            switch sort {
            case .created:
                sorted = t.sorted { $0.0.startedAt ?? "" < $1.0.startedAt ?? "" }
            case .memory:
                sorted = t.sorted {
                    (familyRSS($0.0, $0.1) ?? 0) > (familyRSS($1.0, $1.1) ?? 0)
                }
            case .impact:
                sorted = t.sorted {
                    familyImpact(rss: familyRSS($0.0, $0.1), cpu: familyCPU($0.0, $0.1)) >
                        familyImpact(rss: familyRSS($1.0, $1.1), cpu: familyCPU($1.0, $1.1))
                }
            case .lastActivity:
                sorted = t.sorted { familyLastSeen($0.0, $0.1) > familyLastSeen($1.0, $1.1) }
            }
            groups[i].trees = sorted
        }
        // Groups by their own strongest activity.
        return groups.sorted { ($0.lastSeenAt ?? "") > ($1.lastSeenAt ?? "") }
    }

    /// Flat, pre-sorted rows for the popover list — roots carry a depth and
    /// the family aggregate so the View layer is one dumb ForEach with zero
    /// nested-generic inference (nested AgentTree + .children keypaths made
    /// SwiftUI's ForEach overloads ambiguous).
    public struct AgentRow: Identifiable {
        public let agent: AgentSummaryModel
        /// 0 = session root, 1 = direct child of a root.
        public let depth: Int
        /// Number of subprocesses under this row (roots only).
        public let childCount: Int
        /// Family memory (roots only; nil when daemon supplied no RSS).
        public let familyRSSBytes: UInt64?
        /// Family CPU (roots only; nil when daemon supplied no CPU data).
        public let familyCPUPercent: Double?
        /// Most recent activity in the family (roots only).
        public let familyLastSeenAt: String?
        public var id: String { agent.id }
    }

    /// One row per process, trees grouped, sorted by the chosen key.
    /// Children are ordered oldest-first within a tree (spawn order reads
    /// like a story); trees by the user's key.
    public func agentRows(sortedBy sort: AgentSort) -> [AgentRow] {
        let kids = childAgents
        let trees = agentRoots.map { root -> (AgentSummaryModel, [AgentSummaryModel]) in
            (root, childrenOf(root, from: kids))
        }
        let ordered: [(AgentSummaryModel, [AgentSummaryModel])]
        switch sort {
        case .created:
            // Newest session last (reading top-down = chronological).
            ordered = trees.sorted { $0.0.startedAt ?? "" < $1.0.startedAt ?? "" }
        case .memory:
            ordered = trees.sorted {
                (familyRSS($0.0, $0.1) ?? 0) > (familyRSS($1.0, $1.1) ?? 0)
            }
        case .impact:
            ordered = trees.sorted {
                familyImpact(rss: familyRSS($0.0, $0.1), cpu: familyCPU($0.0, $0.1)) >
                    familyImpact(rss: familyRSS($1.0, $1.1), cpu: familyCPU($1.0, $1.1))
            }
        case .lastActivity:
            // Most recently active first: the session the user probably
            // wants to look at is at the top.
            ordered = trees.sorted {
                familyLastSeen($0.0, $0.1) > familyLastSeen($1.0, $1.1)
            }
        }
        return ordered.flatMap { root, children in
            let famRSS = familyRSS(root, children)
            let famSeen = familyLastSeen(root, children)
            let famCPU = familyCPU(root, children)
            var rows = [AgentRow(agent: root, depth: 0,
                                 childCount: children.count,
                                 familyRSSBytes: famRSS,
                                 familyCPUPercent: famCPU,
                                 familyLastSeenAt: famSeen)]
            rows += children.map {
                AgentRow(agent: $0, depth: 1, childCount: 0,
                         familyRSSBytes: nil, familyCPUPercent: nil, familyLastSeenAt: nil)
            }
            return rows
        }
    }

    /// Session board: one row per tree root, helpers omitted. No cap — the
    /// popover scrolls. cwdLeaf on the agent is the glance label.
    /// Memoised on the `status` it was built from: a render with the same
    /// status and sort reuses the rows.
    public func sessionBoardRows(sortedBy sort: AgentSort) -> [AgentRow] {
        if let memo = sessionRowsMemo, memo.generation == statusGeneration, memo.sort == sort {
            return memo.rows
        }
        let rows = buildSessionBoardRows(sort)
        sessionRowsMemo = (statusGeneration, sort, rows)
        return rows
    }

    private func buildSessionBoardRows(_ sort: AgentSort) -> [AgentRow] {
        if let trees = status?.trees, !trees.isEmpty {
            let rows = trees.map { t in
                AgentRow(agent: t.root, depth: 0,
                         childCount: t.children.count,
                         familyRSSBytes: t.rssBytes,
                         familyCPUPercent: t.cpuPercent ?? familyCPU(t.root, t.children),
                         familyLastSeenAt: t.lastSeenAt)
            }
            return sortSessionRows(rows, by: sort)
        }
        return agentRows(sortedBy: sort).filter { $0.depth == 0 }
    }

    /// One harness family (grok-build, codex, claude…) on the session board.
    public struct SessionFamily: Identifiable {
        public let name: String
        public let rows: [AgentRow]
        public var id: String { name }
        public var totalRSSBytes: UInt64? {
            let parts = rows.compactMap(\.familyRSSBytes)
            return parts.isEmpty ? nil : parts.reduce(0, +)
        }
        public var lastSeenAt: String? {
            rows.compactMap(\.familyLastSeenAt).max()
        }
    }

    /// Harness-grouped session board: families ordered by their best row in
    /// the active sort, sessions sorted within. The flat list is unreadable
    /// once the fleet is busy (50 rows is a scroll trap, not an overview).
    public func sessionBoardFamilies(sortedBy sort: AgentSort) -> [SessionFamily] {
        let flat = sessionBoardRows(sortedBy: sort)
        var order: [String] = []
        var byName: [String: [AgentRow]] = [:]
        for row in flat {
            if byName[row.agent.name] == nil {
                byName[row.agent.name] = []
                order.append(row.agent.name)
            }
            byName[row.agent.name]!.append(row)
        }
        return order.map { SessionFamily(name: $0, rows: byName[$0]!) }
    }

    /// The hero's one button under the top flag: the served recommended
    /// action run in place, or the console.
    public enum HeroAction: Equatable {
        case perform(FlagExplainAction)
        case openConsole(tab: String)
    }

    /// Served action ids the popover runs in place (no confirmation); any
    /// other recommendation (`kill`, `open-incident`) opens the console.
    static let inPlaceActionIDs: Set<String> = ["allow-host", "allow-path", "mute-rule-host", "mute-class", "dismiss"]

    static func heroAction(for flag: FlagModel) -> HeroAction {
        if let rec = flag.explain?.recommended, inPlaceActionIDs.contains(rec.id) {
            return .perform(rec)
        }
        return .openConsole(tab: "findings")
    }

    /// Match the daemon's headline before falling back for older daemons.
    public var heroFlag: FlagModel? {
        if let item = posture?.criticalItem {
            return item.kind == "flag" ? unactedFlags.first { $0.id == item.id } : nil
        }
        return unactedFlags.first
    }

    /// The in-place action the hero ran last and how it went.
    public struct InPlaceAction: Equatable {
        public enum Phase: Equatable {
            case running, done
            /// The mutation succeeded but the follow-up flag acknowledge did
            /// not — the button stays disabled (re-running the mutation
            /// would repeat it) while the message says the finding still
            /// needs a look.
            case doneWithWarning(String)
            case failed(String)

            /// Whether the act button should stay disabled: true for every
            /// terminal-success outcome, false only when the action itself
            /// failed and is safe to retry.
            var keepsButtonDisabled: Bool {
                switch self {
                case .running, .done, .doneWithWarning: return true
                case .failed: return false
                }
            }
        }
        public let flagID: String
        public let sessionID: String?
        public let findingTitle: String
        public let assessment: FindingAssessmentModel?
        public let action: FlagExplainAction
        public var phase: Phase
    }
    @Published public private(set) var inPlaceAction: InPlaceAction?
    @Published public private(set) var inPlaceResultHidden = false

    /// Hide feedback without releasing the successful mutation's retry guard.
    public func dismissInPlaceResult() {
        guard let run = inPlaceAction, run.phase != .running else { return }
        inPlaceResultHidden = true
    }

    /// allow-host and allow-path only mutate policy on the daemon — unlike
    /// the web console (web_dist/app.js explainAct), they don't acknowledge
    /// the flag they were served for. mute-rule-host, mute-class and dismiss
    /// already close the loop server-side (POST /mute's AcknowledgeRuleHost,
    /// POST /flags/acknowledge itself), so only these two need the follow-up.
    static let actionsRequiringAcknowledge: Set<String> = ["allow-host", "allow-path"]

    /// Run a served action from the popover. The button disables while it
    /// runs; success refetches flags and posture, failure re-enables it with
    /// the error. allow-host/allow-path additionally acknowledge the flag
    /// after the mutation succeeds — if that fails, the mutation already
    /// happened (retrying would repeat it), so the button stays disabled and
    /// the result line names the partial failure.
    public func performInPlace(_ action: FlagExplainAction, on flag: FlagModel) async {
        if inPlaceAction?.phase == .running { return }
        if let run = inPlaceAction, run.flagID == flag.id, run.phase.keepsButtonDisabled { return }
        let assessment = flag.explain?.assessment ?? posture?.items?.first { $0.kind == "flag" && $0.id == flag.id }?.assessment
        inPlaceResultHidden = false
        inPlaceAction = InPlaceAction(flagID: flag.id, sessionID: flag.sessionId,
            findingTitle: flag.title?.isEmpty == false ? flag.title! : flag.rule,
            assessment: assessment, action: action, phase: .running)
        do {
            try await client.perform(action)
            if Self.actionsRequiringAcknowledge.contains(action.id) {
                do {
                    try await client.acknowledgeFlag(id: flag.id)
                    inPlaceAction?.phase = .done
                } catch {
                    inPlaceAction?.phase = .doneWithWarning("Allowed · dismiss failed: \(error.localizedDescription)")
                }
            } else {
                inPlaceAction?.phase = .done
            }
            await lightRefresh([.flags, .posture])
        } catch {
            inPlaceAction?.phase = .failed(error.localizedDescription)
        }
    }

    private func sortSessionRows(_ rows: [AgentRow], by sort: AgentSort) -> [AgentRow] {
        switch sort {
        case .created:
            return rows.sorted { ($0.agent.startedAt ?? "") < ($1.agent.startedAt ?? "") }
        case .memory:
            return rows.sorted { ($0.familyRSSBytes ?? 0) > ($1.familyRSSBytes ?? 0) }
        case .impact:
            return rows.sorted {
                familyImpact(rss: $0.familyRSSBytes, cpu: $0.familyCPUPercent) >
                    familyImpact(rss: $1.familyRSSBytes, cpu: $1.familyCPUPercent)
            }
        case .lastActivity:
            return rows.sorted { ($0.familyLastSeenAt ?? "") > ($1.familyLastSeenAt ?? "") }
        }
    }

    private func familyRSS(_ root: AgentSummaryModel, _ kids: [AgentSummaryModel]) -> UInt64? {
        let parts = ([root] + kids).compactMap(\.rssBytes)
        return parts.isEmpty ? nil : parts.reduce(0, +)
    }

    private func familyLastSeen(_ root: AgentSummaryModel, _ kids: [AgentSummaryModel]) -> String {
        ([root] + kids).compactMap(\.lastSeenAt).max() ?? ""
    }

    private func familyCPU(_ root: AgentSummaryModel, _ kids: [AgentSummaryModel]) -> Double? {
        let parts = ([root] + kids).compactMap(\.cpuPercent)
        return parts.isEmpty ? nil : parts.reduce(0, +)
    }

    /// Pressure relative to the first diagnostic thresholds: 4 GiB memory
    /// or one fully occupied core. The stronger signal wins.
    private func familyImpact(rss: UInt64?, cpu: Double?) -> Double {
        max(Double(rss ?? 0) / Double(4 * 1024 * 1024 * 1024), (cpu ?? 0) / 100)
    }

    /// Trees sorted by the chosen key (structured form; the popover uses
    /// the flat `agentRows`).
    public func agentTrees(sortedBy sort: AgentSort) -> [AgentTree] {
        let kids = childAgents
        let trees = agentRoots.map { root -> AgentTree in
            AgentTree(root: root, children: childrenOf(root, from: kids))
        }
        switch sort {
        case .created:
            return trees.sorted { ($0.root.startedAt ?? "") < ($1.root.startedAt ?? "") }
        case .memory:
            return trees.sorted { ($0.totalRSSBytes ?? 0) > ($1.totalRSSBytes ?? 0) }
        case .impact:
            return trees.sorted {
                familyImpact(rss: $0.totalRSSBytes, cpu: $0.totalCPUPercent) >
                    familyImpact(rss: $1.totalRSSBytes, cpu: $1.totalCPUPercent)
            }
        case .lastActivity:
            return trees.sorted { ($0.lastSeenAt ?? "") > ($1.lastSeenAt ?? "") }
        }
    }

    /// The human-meaningful count: distinct agent trees, not processes.
    public var activeAgentCount: Int { status?.activeAgents ?? agentRoots.count }

    /// Total tagged processes across all trees (helpers included).
    public var trackedProcessCount: Int { status?.trackedProcesses ?? activeAgents.count }

    public var uninspectedEgress: Int { status?.uninspectedEgress ?? 0 }

    /// Flags that still need a decision: not acknowledged and critical by
    /// observed risk (detector severity >= 3 when the risk is unknown).
    /// Review state and advisor verdicts do not enter; lower risks stay in
    /// the console's history.
    public var unactedFlags: [FlagModel] {
        flags.filter { $0.acknowledged != true && $0.assessmentSeverity >= 3 }
    }

    /// Incidents that still need attention: not resolved. The status icon used
    /// to key on `!incidents.isEmpty`, so a resolved incident kept the angry
    /// shield lit forever — out of sync with the hero, which already filtered.
    public var unresolvedIncidents: [IncidentReportModel] {
        incidents.filter { $0.workflow?.status != "resolved" }
    }

    /// Criticals that still need a decision: severity >= 3, not acknowledged.
    /// The single source of truth for the status icon AND the hero, so the two
    /// can never disagree ("the menu bar warning is always there no matter
    /// what" — it was counting long-handled flags).
    public var unactedCriticals: [FlagModel] {
        flags.filter { $0.acknowledged != true && $0.assessmentSeverity >= 3 }
    }

    /// The one predicate the icon, hero and badge read: the daemon's /posture
    /// state. Flag/incident fallback covers pre-posture daemons.
    public var needsAttention: Bool {
		if connected && !staleSections.isEmpty { return true }
        if let posture { return posture.state != "all-clear" }
        return !unresolvedIncidents.isEmpty || !unactedCriticals.isEmpty
    }

    /// Total resident memory across every tagged agent process — the header's
    /// glanceable "what do my agents cost" number. nil when the daemon
    /// supplied no RSS (older daemons).
    public var totalAgentMemory: UInt64? {
        let parts = activeAgents.compactMap(\.rssBytes)
        guard !parts.isEmpty else { return nil }
        return parts.reduce(0, +)
    }

    public struct FirewallRuleRow: Identifiable {
        public let id: String
        public let stat: RuleStatModel
    }

    /// Firewall rules sorted by id, with their stats.
    public var firewallRules: [FirewallRuleRow] {
        (status?.firewallStats ?? [:]).sorted { $0.key < $1.key }.map { FirewallRuleRow(id: $0.key, stat: $0.value) }
    }

    public var monitorVendorKeyIDs: [String] {
        firewallRules.filter { $0.stat.type == "vendor-key" && ($0.stat.mode ?? "monitor") != "block" }.map(\.id).sorted()
    }

    public var showFleetPanel: Bool { status?.fleetConfigured == true }

    public func promoteVendorKeys() {
        Task {
            do {
                try await client.promoteFirewallType("vendor-key", mode: "block")
                self.actionError = nil
            } catch {
                let msg = "could not block vendor-key rules: \(error.localizedDescription)"
                self.actionError = msg
                self.lastError = self.staleDataWarning ?? msg
                self.onChange?()
            }
            self.fetch()
        }
    }

    public var firewallWouldBlock: Int { firewallRules.reduce(0) { $0 + $1.stat.wouldBlock } }
    public var firewallBlocked: Int { firewallRules.reduce(0) { $0 + $1.stat.blocked } }
    public var isEnforcing: Bool { firewallRules.contains { $0.stat.blocked > 0 } }

    /// Populated state for previews/snapshots (no daemon needed).
    public static func preview() -> AppState {
        let s = AppState()
        s.status = StatusResponse(
            running: true, uptime: "4h 12m", activeAgents: 2,
            agents: [
                AgentSummaryModel(pid: 5821, name: "claude", cwd: "/Users/dev/workspace/api-service"),
                AgentSummaryModel(pid: 6033, name: "grok-build", cwd: "/Users/dev/projects/web-app"),
            ],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 2,
            firewallStats: [
                "anthropic-key": RuleStatModel(wouldBlock: 5, blocked: 0, legit: 12, mode: "monitor"),
                "aws-key": RuleStatModel(wouldBlock: 2, blocked: 1, legit: 0, mode: "block"),
            ])
        s.flags = [FlagModel(id: "f1", rule: "proxy-secret-leak", severity: 3, ts: "",
                             pid: 6033, agent: "grok-build",
                             evidence: [EvidenceItemModel(kind: "violation", label: "anthropic-key", text: "anthropic-key detected in request body to logs.example.com")])]
        s.pendingGuard = GuardPending(id: "g1", agent: "claude", tool: "Read",
                                      path: "/Users/dev/workspace/api-service/.env",
                                      ruleID: "env-files", ts: "", scopeText: nil, advisor: nil)
        s.connected = true
        return s
    }

    /// All-clear hero state for previews/snapshots.
    public static func previewProtected() -> AppState {
        let s = AppState()
        s.status = StatusResponse(
            running: true, uptime: "2h 5m", activeAgents: 1,
            agents: [AgentSummaryModel(pid: 901, name: "claude", cwd: "/Users/dev/app")],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 0,
            firewallStats: ["anthropic-key": RuleStatModel(wouldBlock: 0, blocked: 0, legit: 41, mode: "monitor")])
        s.connected = true
        return s
    }

    /// Attention hero state (would-block + uninspected + a warning flag).
    public static func previewAttention() -> AppState {
        let s = AppState()
        s.status = StatusResponse(
            running: true, uptime: "2h 5m", activeAgents: 1,
            agents: [AgentSummaryModel(pid: 901, name: "grok-build", cwd: "/Users/dev/web-app")],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 2,
            firewallStats: [
                "anthropic-key": RuleStatModel(wouldBlock: 3, blocked: 0, legit: 12, mode: "monitor"),
                "aws-key": RuleStatModel(wouldBlock: 0, blocked: 0, legit: 5, mode: "block"),
            ])
        s.flags = [FlagModel(id: "f9", rule: "keychain-access", severity: 2, ts: "",
                             pid: 901, agent: "grok-build",
                             evidence: [EvidenceItemModel(kind: "keychain", label: "login.keychain-db", text: "grok-build (pid 901) accessed keychain file login.keychain-db at 2026-09-08T09:00:00Z")])]
        s.connected = true
        return s
    }

    /// Custom-flag hero state for previews and hero regression tests: connected,
    /// proxy up, caller controls the flag list and the blind-spot counters.
    public static func previewFlags(_ flags: [FlagModel], uninspected: Int = 0, wouldBlock: Int = 0) -> AppState {
        let s = AppState()
        s.status = StatusResponse(
            running: true, uptime: "1h", activeAgents: 1,
            agents: [AgentSummaryModel(pid: 901, name: "grok-build", cwd: "/tmp")],
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: uninspected,
            firewallStats: wouldBlock > 0
                ? ["aws-key": RuleStatModel(wouldBlock: wouldBlock, mode: "monitor")]
                : [:])
        s.flags = flags
        s.connected = true
        return s
    }

    /// Custom-agent state for session-board tests: connected, caller controls
    /// the process list (roots are derived from it).
    public static func previewAgents(_ agents: [AgentSummaryModel]) -> AppState {
        let s = AppState()
        s.status = StatusResponse(
            running: true, uptime: "1h", activeAgents: agents.count,
            agents: agents,
            proxyEnabled: true, proxyPort: 8443, uninspectedEgress: 0,
            firewallStats: [:])
        s.connected = true
        return s
    }

    /// Custom-state for the status-icon/hero sync tests: caller controls flags
    /// AND incidents so the acknowledged/resolved filters can be exercised.
    public static func previewFlagsAndIncidents(_ flags: [FlagModel], _ incidents: [IncidentReportModel]) -> AppState {
        let s = previewFlags(flags)
        s.incidents = incidents
        return s
    }
}
