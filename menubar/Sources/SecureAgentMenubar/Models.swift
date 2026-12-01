import Foundation

public struct ResourceSnapshotModel: Codable, Sendable {
    public let host: HostPressureModel?
    public let sessions: [ResourceSessionModel]?
	public let interventions: [ResourceOutcomeModel]?

    public init(host: HostPressureModel?, sessions: [ResourceSessionModel]? = nil, interventions: [ResourceOutcomeModel]? = nil) {
        self.host = host
        self.sessions = sessions
		self.interventions = interventions
    }
}

public struct ResourceOutcomeModel: Codable, Sendable, Identifiable {
 public let id: String
 public let kind: String
 public let status: String
 public let verification: String
 public let verifiedBy: String?
 public let limits: [String]?
 public let error: String?
 enum CodingKeys: String, CodingKey {
  case id, kind, status, verification, limits, error
  case verifiedBy = "verified_by"
 }
 public var summary: String {
  let application = ["requested":"requested", "applied":"applied", "partial":"partially applied", "failed":"failed", "cancelled":"cancelled"][status] ?? "application unknown"
  let observed = verification == "verified" && verifiedBy == "captured-family-absent" ? "captured family absent" : verification == "observed" ? "resource samples observed" : verification == "pending" ? "observing up to 3 samples / 15 seconds" : "verification unknown"
  return "\(kind.replacingOccurrences(of: "_", with: " ").capitalized) · \(application) · \(observed)"
 }
}

public struct ResourceSessionModel: Codable, Sendable {
    public let key: String
    public let name: String
    /// "infra" for shared infrastructure (IDEs, model servers); nil/"agent"
    /// for real coding agents. Nil on older daemons.
    public let kind: String?
    public let control: ResourceSessionControlModel?

    /// Infra sessions render as shared infrastructure, not agent sessions.
    public var isInfra: Bool { kind == "infra" }

    public init(key: String, name: String, kind: String? = nil, control: ResourceSessionControlModel? = nil) {
        self.key = key
        self.name = name
        self.kind = kind
        self.control = control
    }
}

public struct ResourceSessionControlModel: Codable, Sendable {
    public let state: String
    public let pendingID: String?
    public let lastAction: String?
    public let lastError: String?
    public let nextAction: String?
    public let paused: Bool?

    enum CodingKeys: String, CodingKey {
        case state
        case pendingID = "pending_id"
        case lastAction = "last_action"
        case lastError = "last_error"
        case nextAction = "next_action"
        case paused
    }

    public init(state: String, pendingID: String? = nil, lastAction: String? = nil,
                lastError: String? = nil, nextAction: String? = nil, paused: Bool? = nil) {
        self.state = state
        self.pendingID = pendingID
        self.lastAction = lastAction
        self.lastError = lastError
        self.nextAction = nextAction
        self.paused = paused
    }
}

public struct ResourceInterventionNotice: Equatable, Sendable {
    public let sessionKey: String
    public let sessionName: String
    public let state: String
    public let action: String?
    public let error: String?
}

public struct HostPressureModel: Codable, Sendable {
    public let totalMemoryBytes: UInt64?
    public let freeMemoryBytes: UInt64?
    public let availableMemoryBytes: UInt64?
    public let compressedMemoryBytes: UInt64?
    public let usedMemoryBytes: UInt64?
    public let agentMemoryBytes: UInt64?
    public let nonAgentMemoryBytes: UInt64?
    public let swapTotalBytes: UInt64?
    public let swapUsedBytes: UInt64?
    public let headroomPercent: Double?
    public let agentMemoryPercent: Double?
    public let systemCPUPercent: Double?
    public let agentCPUPercent: Double?
    public let nonAgentCPUPercent: Double?
    public let load1: Double?
    public let logicalCPUCount: Int?
    public let memoryPressure: String
    public let thermalState: String
    public let headroomScore: Int
    public let capacity: String

    enum CodingKeys: String, CodingKey {
        case totalMemoryBytes = "total_memory_bytes"
        case freeMemoryBytes = "free_memory_bytes"
        case availableMemoryBytes = "available_memory_bytes"
        case compressedMemoryBytes = "compressed_memory_bytes"
        case usedMemoryBytes = "used_memory_bytes"
        case agentMemoryBytes = "agent_memory_bytes"
        case nonAgentMemoryBytes = "non_agent_memory_bytes"
        case swapTotalBytes = "swap_total_bytes"
        case swapUsedBytes = "swap_used_bytes"
        case headroomPercent = "headroom_percent"
        case agentMemoryPercent = "agent_memory_percent"
        case systemCPUPercent = "system_cpu_percent"
        case agentCPUPercent = "agent_cpu_percent"
        case nonAgentCPUPercent = "non_agent_cpu_percent"
        case load1 = "load_1"
        case logicalCPUCount = "logical_cpu_count"
        case memoryPressure = "memory_pressure"
        case thermalState = "thermal_state"
        case headroomScore = "headroom_score"
        case capacity
    }

    public init(totalMemoryBytes: UInt64? = nil, freeMemoryBytes: UInt64? = nil,
                availableMemoryBytes: UInt64? = nil, compressedMemoryBytes: UInt64? = nil,
                usedMemoryBytes: UInt64? = nil, agentMemoryBytes: UInt64? = nil,
                nonAgentMemoryBytes: UInt64? = nil, swapTotalBytes: UInt64? = nil,
                swapUsedBytes: UInt64? = nil, headroomPercent: Double? = nil,
                agentMemoryPercent: Double? = nil, systemCPUPercent: Double? = nil,
                agentCPUPercent: Double? = nil, nonAgentCPUPercent: Double? = nil,
                load1: Double? = nil, logicalCPUCount: Int? = nil,
                memoryPressure: String = "unknown", thermalState: String = "unknown",
                headroomScore: Int = 0, capacity: String = "unknown") {
        self.totalMemoryBytes = totalMemoryBytes
        self.freeMemoryBytes = freeMemoryBytes
        self.availableMemoryBytes = availableMemoryBytes
        self.compressedMemoryBytes = compressedMemoryBytes
        self.usedMemoryBytes = usedMemoryBytes
        self.agentMemoryBytes = agentMemoryBytes
        self.nonAgentMemoryBytes = nonAgentMemoryBytes
        self.swapTotalBytes = swapTotalBytes
        self.swapUsedBytes = swapUsedBytes
        self.headroomPercent = headroomPercent
        self.agentMemoryPercent = agentMemoryPercent
        self.systemCPUPercent = systemCPUPercent
        self.agentCPUPercent = agentCPUPercent
        self.nonAgentCPUPercent = nonAgentCPUPercent
        self.load1 = load1
        self.logicalCPUCount = logicalCPUCount
        self.memoryPressure = memoryPressure
        self.thermalState = thermalState
        self.headroomScore = headroomScore
        self.capacity = capacity
    }
}

public struct AgentSummaryModel: Codable, Identifiable, Sendable {
    /// pid alone can collide across pid reuse while a stale row lingers in the
    /// list; pid+name is still wrong only if the same process is listed twice,
    /// which the tagger's pid-keyed table prevents.
    public var id: String { "\(pid)-\(name)" }
    public let pid: Int32
    public let name: String
    /// "infra" for shared infrastructure (IDEs, model servers); nil (older
    /// daemons) reads as a regular agent.
    public let kind: String?
    public var isInfra: Bool { kind == "infra" }
    public let exePath: String?
    public let cwd: String?
    /// The family root this process belongs to (itself when it IS the root).
    /// 0/nil on older daemons — treat as its own root then.
    public let rootPid: Int32?
    /// Direct parent pid (nil on older daemons). The tree view uses this to
    /// indent subagents under the session that spawned them.
    public let ppid: Int32?
    /// Process start (RFC3339) — the "created" sort key.
    public let startedAt: String?
    /// Most recent event attributed to this process (RFC3339) — the
    /// "last activity" sort key and the is-it-doing-anything signal.
    public let lastSeenAt: String?
    /// Resident memory in bytes (0/nil when the daemon couldn't read it).
    public let rssBytes: UInt64?
    /// Current CPU use as a percentage of one core. Values may exceed 100
    /// when a process uses multiple cores; nil means unavailable.
    public let cpuPercent: Double?
    /// True when this tagged process's parent has already exited (daemon
    /// reports is_orphan) — displayed so a weird-looking row is explainable.
    /// nil (older daemons) reads as "not orphan" here; the row simply shows
    /// nothing rather than a wrong glyph.
    public var isOrphanLike: Bool { isOrphan ?? false }

    public let isOrphan: Bool?

    /// Durable-session identity, joined by root pid on /status. Lets a row
    /// read "claude · secure-agent@main" instead of a bare process cwd.
    public let sessionID: String?
    public let workspace: String?
    public let repo: String?
    public let branch: String?
    /// The agent that spawned the session ("quill (openclaw)"); nil for
    /// the user's own sessions and older daemons.
    public let origin: String?

    enum CodingKeys: String, CodingKey {
        case pid
        case name
        case kind
        case exePath = "exe_path"
        case cwd
        case rootPid = "root_pid"
        case ppid
        case startedAt = "started_at"
        case lastSeenAt = "last_seen_at"
        case rssBytes = "rss_bytes"
        case cpuPercent = "cpu_percent"
        case isOrphan = "is_orphan"
        case sessionID = "session_id"
        case workspace
        case repo
        case branch
        case origin
    }

    public init(pid: Int32, name: String, kind: String? = nil, exePath: String? = nil, cwd: String? = nil, rootPid: Int32? = nil,
                ppid: Int32? = nil, startedAt: String? = nil, lastSeenAt: String? = nil, rssBytes: UInt64? = nil,
                isOrphan: Bool? = nil, cpuPercent: Double? = nil, sessionID: String? = nil,
                workspace: String? = nil, repo: String? = nil, branch: String? = nil, origin: String? = nil) {
        self.pid = pid
        self.name = name
        self.kind = kind
        self.exePath = exePath
        self.cwd = cwd
        self.rootPid = rootPid
        self.ppid = ppid
        self.startedAt = startedAt
        self.lastSeenAt = lastSeenAt
        self.rssBytes = rssBytes
        self.isOrphan = isOrphan
        self.cpuPercent = cpuPercent
        self.sessionID = sessionID
        self.workspace = workspace
        self.repo = repo
        self.branch = branch
        self.origin = origin
    }

    /// The spawning agent's name ("quill (openclaw)" → "quill"); "" for
    /// the user's own sessions.
    public var originAgent: String {
        guard let origin, !origin.isEmpty else { return "" }
        let suffix = " (openclaw)"
        return origin.hasSuffix(suffix) ? String(origin.dropLast(suffix.count)) : origin
    }

    /// Session-card title: cwdLeaf, then " · <agent>" when an agent spawned
    /// the session (the console's sessionTitle rule).
    public var cardTitle: String {
        let agent = originAgent
        return agent.isEmpty ? cwdLeaf : "\(cwdLeaf) · \(agent)"
    }

    /// Glance label: the project folder, falling back to the harness name.
    /// Prefers the durable session's repo when the process cwd is unhelpful
    /// (agents launched from "/" or a temp dir produced a bare "/" label).
    public var cwdLeaf: String {
        if let repo, !repo.isEmpty { return repo }
        let ws = (workspace?.isEmpty == false ? workspace : cwd)
        if let ws, !ws.isEmpty, ws != "/" {
            return (ws as NSString).lastPathComponent
        }
        return name
    }

    /// "repo@branch" when the session knows them, else "". Shown under the
    /// harness name on a session card.
    public var repoBranch: String {
        guard let repo, !repo.isEmpty else { return "" }
        guard let branch, !branch.isEmpty else { return repo }
        return "\(repo)@\(branch)"
    }
}

/// One session tree as emitted by the daemon (`trees` on /status).
public struct AgentTreeModel: Codable, Sendable {
    public let root: AgentSummaryModel
    public let children: [AgentSummaryModel]
    public let rssBytes: UInt64?
    public let lastSeenAt: String?
    public let cpuPercent: Double?

    enum CodingKeys: String, CodingKey {
        case root, children
        case rssBytes = "rss_bytes"
        case lastSeenAt = "last_seen_at"
        case cpuPercent = "cpu_percent"
    }

    public init(root: AgentSummaryModel, children: [AgentSummaryModel] = [], rssBytes: UInt64? = nil,
                lastSeenAt: String? = nil, cpuPercent: Double? = nil) {
        self.root = root
        self.children = children
        self.rssBytes = rssBytes
        self.lastSeenAt = lastSeenAt
        self.cpuPercent = cpuPercent
    }
}

public struct RuleStatModel: Codable, Sendable {
    public let wouldBlock: Int
    public let blocked: Int
    public let legit: Int
    public let suspect: Int
    public let mode: String?
    public let type: String?

    enum CodingKeys: String, CodingKey {
        case wouldBlock = "would_block"
        case blocked
        case legit
        case suspect
        case mode
        case type
    }

    public init(wouldBlock: Int = 0, blocked: Int = 0, legit: Int = 0, suspect: Int = 0, mode: String? = nil, type: String? = nil) {
        self.wouldBlock = wouldBlock
        self.blocked = blocked
        self.legit = legit
        self.suspect = suspect
        self.mode = mode
        self.type = type
    }
}

/// One per-path guard exception (menubar view of guard_path_allows).
public struct GuardPathAllowModel: Codable, Identifiable, Sendable {
    public let agent: String
    public let ruleID: String
    public let path: String
    public let createdAt: String?

    enum CodingKeys: String, CodingKey {
        case agent
        case ruleID = "rule_id"
        case path
        case createdAt = "created_at"
    }

    public init(agent: String, ruleID: String, path: String, createdAt: String? = nil) {
        self.agent = agent
        self.ruleID = ruleID
        self.path = path
        self.createdAt = createdAt
    }

    public var id: String { "\(agent)-\(ruleID)-\(path)" }
}

/// Health of one supervised collector worker (eslogger, netsampler,
/// transcript). Surfaced so a dead/abandoned collector cannot masquerade as
/// healthy — "why are transcripts thin" deserves an on-screen answer.
public struct HealthModel: Codable, Identifiable, Sendable {
    public let name: String
    public let running: Bool
    /// True when the supervisor gave up on this worker (permanent failure or
    /// sustained crash-looping) — it will NOT come back without a restart.
    public let abandoned: Bool
    public let restarts: Int
    public let lastError: String?
    /// RFC3339 of the worker's most recent published event — running but
    /// silent is the "monitor gone blind" signal. Nil on older daemons.
    public let lastProduced: String?

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, running, abandoned, restarts
        case lastError = "last_error"
        case lastProduced = "last_produced"
    }
}

/// How many running harnesses the daemon is actually seeing (`coverage` in
/// /status). The monitor reporting its own blindness.
public struct CoverageModel: Codable, Sendable {
    public let harnessesActive: Int
    public let harnessesSeen: Int
	public let sessions: [SessionCoverageModel]?
	public let sessionsStale: Bool?
	public let sessionsTruncated: Bool?
	public let probes: [CoverageProbeReceiptModel]?

    enum CodingKeys: String, CodingKey {
        case harnessesActive = "harnesses_active"
        case harnessesSeen = "harnesses_seen"
		case sessions, probes
		case sessionsStale = "sessions_stale"
		case sessionsTruncated = "sessions_truncated"
    }
}

public struct CoveragePathModel: Codable, Sendable {
    public let supported: Bool
    public let state: String
    public let lastSeen: String?
    public let detail: String
    enum CodingKeys: String, CodingKey { case supported, state, detail; case lastSeen = "last_seen" }
}

public struct SessionCoverageModel: Codable, Sendable {
    public let sessionID: String?
    public let harness: String
    public let workspace: String?
    public let rootPID: Int32
    public let identityBasis: String
    public let guardPath: CoveragePathModel
    public let trace: CoveragePathModel
    public let payload: CoveragePathModel
    enum CodingKeys: String, CodingKey {
        case harness, workspace, trace, payload
        case sessionID = "session_id", rootPID = "root_pid", identityBasis = "identity_basis", guardPath = "guard"
    }
}

public struct CoverageProbeChallengeModel: Codable, Sendable {
    public let id: String
    public let harness: String
    public let hookPath: String
    public let path: String
    public let expiresAt: String

    public init(id: String, harness: String, hookPath: String, path: String = "", expiresAt: String = "") {
        self.id = id
        self.harness = harness
        self.hookPath = hookPath
        self.path = path
        self.expiresAt = expiresAt
    }

    enum CodingKeys: String, CodingKey { case id, harness, path; case hookPath = "hook_path", expiresAt = "expires_at" }
}

public struct CoverageProbeReceiptModel: Codable, Sendable {
    public let harness: String
    public let hookPath: String
    public let checkedAt: String
    public let state: String
    public let detail: String

    public init(harness: String, hookPath: String = "", checkedAt: String = "", state: String = "passed", detail: String = "") {
        self.harness = harness
        self.hookPath = hookPath
        self.checkedAt = checkedAt
        self.state = state
        self.detail = detail
    }

    enum CodingKeys: String, CodingKey { case harness, state, detail; case hookPath = "hook_path", checkedAt = "checked_at" }
}

public struct StatusResponse: Codable, Sendable {
    public let running: Bool
    public let version: String?
    public let uptime: String
    public let activeAgents: Int
    /// Distinct infra tree roots (IDEs, local model servers) — shown beside,
    /// never inside, activeAgents. Nil on older daemons.
    public let infraCount: Int?
    /// Var (not let): value semantics make this safe, and tests seed agent
    /// lists after constructing a StatusResponse.
    public var agents: [AgentSummaryModel]?
    /// Daemon-grouped session trees. Nil on older daemons — the popover
    /// regroups the flat list then.
    public var trees: [AgentTreeModel]?
    public let proxyEnabled: Bool?
    public let proxyPort: Int?
    public let uninspectedEgress: Int?
    public var firewallStats: [String: RuleStatModel]?
    /// Total tagged processes across all agent trees (nil on older daemons).
    public let trackedProcesses: Int?
    /// Collector worker health (nil on older daemons).
    public var collectors: [HealthModel]?
    /// Live advisor health (nil on older daemons): lets the UI say "advisor
    /// offline" instead of offering actions that silently do nothing.
    public let advisorHealth: AdvisorHealthModel?
    public var fleetConfigured: Bool?
    /// Harness coverage (nil on older daemons).
    public let coverage: CoverageModel?
    /// The file-telemetry collector's service and spool facts (nil on older
    /// daemons and when the daemon does not probe it).
    public var esService: ESServiceSnapshotModel?

    enum CodingKeys: String, CodingKey {
        case running
        case version
        case uptime
        case activeAgents = "active_agents"
        case infraCount = "infra_count"
        case agents
        case trees
        case proxyEnabled = "proxy_enabled"
        case proxyPort = "proxy_port"
        case uninspectedEgress = "uninspected_egress"
        case firewallStats = "firewall_stats"
        case trackedProcesses = "tracked_processes"
        case collectors
        case advisorHealth = "advisor_health"
        case fleetConfigured = "fleet_configured"
        case coverage
        case esService = "es_service"
    }

    public init(running: Bool, uptime: String, activeAgents: Int, infraCount: Int? = nil, agents: [AgentSummaryModel]? = nil, trees: [AgentTreeModel]? = nil, proxyEnabled: Bool? = nil, proxyPort: Int? = nil, uninspectedEgress: Int? = nil, firewallStats: [String: RuleStatModel]? = nil, trackedProcesses: Int? = nil, collectors: [HealthModel]? = nil, version: String? = nil, advisorHealth: AdvisorHealthModel? = nil, fleetConfigured: Bool? = nil, coverage: CoverageModel? = nil) {
        self.running = running
        self.version = version
        self.uptime = uptime
        self.activeAgents = activeAgents
        self.infraCount = infraCount
        self.agents = agents
        self.trees = trees
        self.proxyEnabled = proxyEnabled
        self.proxyPort = proxyPort
        self.uninspectedEgress = uninspectedEgress
        self.firewallStats = firewallStats
        self.trackedProcesses = trackedProcesses
        self.collectors = collectors
        self.advisorHealth = advisorHealth
        self.fleetConfigured = fleetConfigured
        self.coverage = coverage
    }
}

/// `/status` `es_service`: the file-telemetry collector's launchd state and
/// its spool's size, mtime and drain stats.
public struct ESServiceSnapshotModel: Codable, Sendable, Equatable {
    public let state: String
    public let spoolSize: Int64?
    /// RFC 3339; Go's zero time when the spool is absent.
    public let spoolMtime: String?
    public let flooding: Bool?
    public let unparsedShare: Double?
    public let bytesLost: UInt64?
    /// True while `bytesLost` grew within the daemon's loss window.
    public let losing: Bool?

    enum CodingKeys: String, CodingKey {
        case state
        case spoolSize = "spool_size"
        case spoolMtime = "spool_mtime"
        case flooding
        case unparsedShare = "unparsed_share"
        case bytesLost = "bytes_lost"
        case losing
    }

    public init(state: String, spoolSize: Int64? = nil, spoolMtime: String? = nil,
                flooding: Bool? = nil, unparsedShare: Double? = nil, bytesLost: UInt64? = nil,
                losing: Bool? = nil) {
        self.state = state
        self.spoolSize = spoolSize
        self.spoolMtime = spoolMtime
        self.flooding = flooding
        self.unparsedShare = unparsedShare
        self.bytesLost = bytesLost
        self.losing = losing
    }

    /// The spool mtime; nil when absent, unparseable, or Go's zero time.
    public var spoolMtimeDate: Date? {
        guard let spoolMtime else { return nil }
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = fractional.date(from: spoolMtime) ?? ISO8601DateFormatter().date(from: spoolMtime),
              date.timeIntervalSince1970 > 0 else { return nil }
        return date
    }
}

/// One `/doctor` check as the daemon serves it.
public struct DaemonDoctorCheckModel: Codable, Sendable, Equatable {
    public let id: String
    public let title: String
    /// pass | fail | skip
    public let state: String
    public let detail: String?
    public let fix: String?

    public init(id: String, title: String, state: String, detail: String? = nil, fix: String? = nil) {
        self.id = id
        self.title = title
        self.state = state
        self.detail = detail
        self.fix = fix
    }
}

/// `/doctor`: the daemon's health checks in fixed order. A null or absent
/// list decodes as no checks.
public struct DaemonDoctorReportModel: Codable, Sendable {
    public let checks: [DaemonDoctorCheckModel]

    public init(checks: [DaemonDoctorCheckModel] = []) {
        self.checks = checks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        checks = try c.decodeIfPresent([DaemonDoctorCheckModel].self, forKey: .checks) ?? []
    }

    private enum CodingKeys: String, CodingKey {
        case checks
    }
}

/// /posture headline; attention state is derived daemon-side only.
public struct PostureModel: Codable, Sendable, Equatable {
    public let state: String // all-clear | attention | critical
    public let needsYou: Int
    public let summary: String
    public let connected: Bool
    public let items: [PostureItemModel]?
    public let coverageCount: Int?
    public let attentionSummary: AttentionSummaryModel?

    public init(state: String, needsYou: Int, summary: String, connected: Bool, items: [PostureItemModel]? = nil, coverageCount: Int? = nil, attentionSummary: AttentionSummaryModel? = nil) {
        self.state = state
        self.needsYou = needsYou
        self.summary = summary
        self.connected = connected
        self.items = items
        self.coverageCount = coverageCount
        self.attentionSummary = attentionSummary
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decode(String.self, forKey: .state)
        needsYou = try c.decode(Int.self, forKey: .needsYou)
        summary = try c.decode(String.self, forKey: .summary)
        connected = try c.decode(Bool.self, forKey: .connected)
        items = try c.decodeIfPresent([PostureItemModel].self, forKey: .items)
        coverageCount = try? c.decodeIfPresent(Int.self, forKey: .coverageCount)
        // An optional presentation cannot discard the existing queue/headline.
        attentionSummary = try? c.decodeIfPresent(AttentionSummaryModel.self, forKey: .attentionSummary)
    }

    /// Daemon enumerations, pinned to api.AttentionBuckets and
    /// api.PostureItemAttentionKinds by a drift test in daemon/internal/wiregen.
    static let attentionBuckets = ["decisions", "security", "monitoring", "other"]
    static let postureItemAttentionKinds = ["guard_pending": "guard", "resource_pressure": "resource"]

    public var validatedAttentionSummary: AttentionSummaryModel? {
        guard let s = attentionSummary, s.version == 1, [3, 4].contains(s.buckets.count),
              needsYou >= 0, let coverageCount, coverageCount >= 0 else { return nil }
        let order = Self.attentionBuckets
        var total = 0
        for (index, b) in s.buckets.enumerated() {
            guard b.kind == order[index], b.count >= 0, b.coverageCount >= 0, b.coverageCount <= coverageCount,
                  b.kind == "monitoring" || b.coverageCount == 0 else { return nil }
            let sum = total.addingReportingOverflow(b.count)
            guard !sum.overflow else { return nil }
            total = sum.partialValue
            if b.count == 0 { if b.first != nil { return nil }; continue }
            guard let f = b.first, !f.id.isEmpty else { return nil }
            let matches = (items ?? []).filter { (Self.postureItemAttentionKinds[$0.kind] ?? $0.kind) == f.kind && $0.id == f.id }
            guard matches.count == 1 else { return nil }
        }
        return total == needsYou ? s : nil
    }

    public var criticalItem: PostureItemModel? { items?.first { $0.severity >= 3 } }

    enum CodingKeys: String, CodingKey {
        case state
        case needsYou = "needs_you"
        case summary
        case connected
        case items
        case coverageCount = "coverage_count"
        case attentionSummary = "attention_summary"
    }
}

public struct AttentionSummaryModel: Codable, Sendable, Equatable {
    public let version: Int
    public let buckets: [AttentionBucketModel]
}

public struct AttentionBucketModel: Codable, Sendable, Equatable {
    public let kind: String
    public let count: Int
    public let coverageCount: Int
    public let first: AttentionReferenceModel?
    enum CodingKeys: String, CodingKey { case kind, count, first; case coverageCount = "coverage_count" }
    public var title: String {
        switch kind {
        case "decisions": "Waiting for your decision"
        case "security": "Security review"
        case "monitoring": "Monitoring problems"
        default: "Other attention"
        }
    }
}

public struct AttentionReferenceModel: Codable, Sendable, Equatable {
    public let kind: String
    public let id: String
    public let title: String
    public let sessionID: String?
    enum CodingKeys: String, CodingKey { case kind, id, title; case sessionID = "session_id" }
}

public struct PostureItemModel: Codable, Sendable, Equatable {
    public let kind: String
    public let id: String
    public let title: String
    public let severity: Int
    public let assessment: FindingAssessmentModel?
}

/// The daemon's advisor health snapshot (`advisor_health` in /status).
public struct AdvisorHealthModel: Codable, Sendable {
    public let enabled: Bool
    public let circuitOpen: Bool?
    public let lastError: String?
    public let queueDepth: Int?
    public let model: String?
    public let state: String?
    public let activeKind: String?
    public let activeSubject: String?
    public let elapsedMS: Int64?
    public let timeoutMS: Int64?

    public func isReviewing(flagID: String) -> Bool {
        enabled && circuitOpen != true && activeKind == "flag" && activeSubject == flagID
            && ["preparing", "answering", "inspecting"].contains(state ?? "")
    }

    enum CodingKeys: String, CodingKey {
        case enabled
        case circuitOpen = "circuit_open"
        case lastError = "last_error"
        case queueDepth = "queue_depth"
        case model
        case state
        case activeKind = "active_kind", activeSubject = "active_subject"
        case elapsedMS = "elapsed_ms", timeoutMS = "timeout_ms"
    }
}

public struct AdvisorDiscovery: Codable, Sendable {
    public let servers: [DiscoveredServerModel]
    public let managedModels: [String]
    /// This Mac's chip, memory and free disk, and the models ranked for it.
    /// Absent from daemons that predate recommendations.
    public let machine: MachineProfileModel?
    public let recommendations: [ModelRecommendationModel]?

    enum CodingKeys: String, CodingKey {
        case servers
        case managedModels = "managed_models"
        case machine
        case recommendations
    }

    public init(servers: [DiscoveredServerModel], managedModels: [String],
                machine: MachineProfileModel? = nil, recommendations: [ModelRecommendationModel]? = nil) {
        self.servers = servers
        self.managedModels = managedModels
        self.machine = machine
        self.recommendations = recommendations
    }

    /// The one model the daemon recommends for this Mac, if any.
    public var recommended: ModelRecommendationModel? {
        recommendations?.first { $0.recommended == true }
    }
}

public struct MachineProfileModel: Codable, Sendable {
    public let chip: String
    public let ramBytes: UInt64
    public let freeDiskBytes: UInt64

    enum CodingKeys: String, CodingKey {
        case chip
        case ramBytes = "ram_bytes"
        case freeDiskBytes = "free_disk_bytes"
    }

    /// "Apple M5 Max · 128 GB memory"
    public var summary: String {
        let gb = Double(ramBytes) / 1_073_741_824
        let mem = ramBytes > 0 ? "\(Int(gb.rounded())) GB memory" : "memory unknown"
        return chip.isEmpty ? mem : "\(chip) · \(mem)"
    }
}

public struct ModelRecommendationModel: Codable, Identifiable, Sendable {
    public var id: String { "\(source)|\(endpoint ?? "")|\(modelID)" }
    public let modelID: String
    public let label: String
    public let source: String      // installed | managed
    public let endpoint: String?
    public let bytes: Int64?
    public let fit: String         // fits | tight | too-big | unknown
    public let note: String
    public let recommended: Bool?

    enum CodingKeys: String, CodingKey {
        case modelID = "id"
        case label, source, endpoint, bytes, fit, note, recommended
    }
}

public struct DiscoveredServerModel: Codable, Identifiable, Sendable {
    public var id: String { endpoint }
    public let endpoint: String
    public let kind: String
    public let models: [String]

    public init(endpoint: String, kind: String, models: [String]) {
        self.endpoint = endpoint
        self.kind = kind
        self.models = models
    }
}

public struct RollupPointModel: Codable, Sendable {
    public let bucket: String
    public let kind: String
    public let count: Int
}

public struct AuditEntryModel: Codable, Sendable {
    public let id: Int
    public let ts: String
    public let action: String
    public let rule: String?
    public let detail: String?
}

/// The daemon's notification policy: a default severity bar plus per-rule
/// overrides (true = always notify, false = never). The menubar and the web
/// console read the same store, so one choice silences both surfaces.
public struct NotifyRulesResponse: Codable, Sendable {
    public let defaultMinSeverity: Int
    public let overrides: [String: Bool]
    /// Per-workspace+rule scopes (the more specific tier over `overrides`).
    /// Empty on older daemons.
    public let scopes: [NotifyScopeModel]?

    enum CodingKeys: String, CodingKey {
        case defaultMinSeverity = "default_min_severity"
        case overrides
        case scopes
    }

    public init(defaultMinSeverity: Int, overrides: [String: Bool], scopes: [NotifyScopeModel]? = nil) {
        self.defaultMinSeverity = defaultMinSeverity
        self.overrides = overrides
        self.scopes = scopes
    }

    /// Older daemons (pre-/notify/rules) answer 404 — degrade to the shipped
    /// default policy rather than an error.
    public static let fallback = NotifyRulesResponse(defaultMinSeverity: 3, overrides: [:], scopes: [])
}

/// One per-workspace+rule notification scope.
public struct NotifyScopeModel: Codable, Sendable {
    public let workspace: String
    public let rule: String
    public let notify: Bool
}

public struct AdvisorVerdictModel: Codable, Sendable, Equatable {
    public let assessment: String?
    public let confidence: Double?
    public let rationale: String
    public let suggestedAction: String?
    public let createdAt: String?

    public init(assessment: String?, confidence: Double?, rationale: String, suggestedAction: String?, createdAt: String? = nil) {
        self.assessment = assessment
        self.confidence = confidence
        self.rationale = rationale
        self.suggestedAction = suggestedAction
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case assessment, confidence, rationale
        case suggestedAction = "suggested_action"
        case createdAt = "created_at"
    }
}

/// One piece of flag evidence; older daemons send bare strings (kind "text").
public struct EvidenceItemModel: Codable, Sendable {
    public let kind: String // read | connect | keychain | exec | tcc | violation | text
    public let label: String
    public let sub: String?
    public let ts: String?
    public let text: String?

    /// The legacy display string.
    public var displayText: String {
        if let text, !text.isEmpty { return text }
        if let sub, !sub.isEmpty { return "\(label) (\(sub))" }
        return label
    }

    public init(kind: String = "text", label: String, sub: String? = nil, ts: String? = nil, text: String? = nil) {
        self.kind = kind
        self.label = label
        self.sub = sub
        self.ts = ts
        self.text = text
    }

    /// Test helper: a legacy text line.
    public static func legacy(_ s: String) -> EvidenceItemModel {
        EvidenceItemModel(kind: "text", label: s, text: s)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let s = try? container.decode(String.self) {
            kind = "text"; label = s; sub = nil; ts = nil; text = s
            return
        }
        let obj = try decoder.container(keyedBy: CodingKeys.self)
        kind = try obj.decodeIfPresent(String.self, forKey: .kind) ?? "text"
        label = try obj.decodeIfPresent(String.self, forKey: .label) ?? ""
        sub = try obj.decodeIfPresent(String.self, forKey: .sub)
        ts = try obj.decodeIfPresent(String.self, forKey: .ts)
        text = try obj.decodeIfPresent(String.self, forKey: .text)
    }

    private enum CodingKeys: String, CodingKey { case kind, label, sub, ts, text }
}

public struct FlagModel: Codable, Identifiable, Sendable {
    public let id: String
    public let rule: String
    public let severity: Int
    public let ts: String
    public let pid: Int32
    public let agent: String
    public let evidence: [EvidenceItemModel]
    /// Harness session that produced the flag — the evidence-chain link that
    /// survives PID reuse. Empty for OS-level signals.
    public let sessionId: String?
    /// Session working directory — the key for per-workspace notification
    /// scopes. Nil on older daemons.
    public let workspace: String?
    /// Local advisor triage verdict when one exists. Advisory only.
    public let advisor: AdvisorVerdictModel?
    /// Daemon-served rule title.
    public let title: String?
    /// The daemon's reading of an unacknowledged flag: what happened, one
    /// disposition, and the actions that apply with their exact requests.
    public let explain: FlagExplain?
    /// True when the operator applied a disposition on this flag — it stops
    /// counting as critical and renders dimmed instead of endlessly red.
    public let acknowledged: Bool?
    public let reviewId: String?

    enum CodingKeys: String, CodingKey {
        case id, rule, severity, ts, pid, agent, evidence, advisor, title, explain
        case sessionId = "session_id"
        case workspace
        case acknowledged
        case reviewId = "review_id"
    }

    public init(id: String, rule: String, severity: Int, ts: String, pid: Int32, agent: String,
                evidence: [EvidenceItemModel], sessionId: String? = nil, workspace: String? = nil,
                advisor: AdvisorVerdictModel? = nil,
                acknowledged: Bool? = nil,
                title: String? = nil,
                explain: FlagExplain? = nil, reviewId: String? = nil) {
        self.id = id
        self.rule = rule
        self.severity = severity
        self.ts = ts
        self.pid = pid
        self.agent = agent
        self.evidence = evidence
        self.sessionId = sessionId
        self.workspace = workspace
        self.advisor = advisor
        self.title = title
        self.explain = explain
        self.acknowledged = acknowledged
        self.reviewId = reviewId
    }

    /// Copy with acknowledged=true — the local echo of a successful dismiss,
    /// so the flag leaves the needs-action list without waiting for a poll.
    public func acknowledgedCopy() -> FlagModel {
        FlagModel(id: id, rule: rule, severity: severity, ts: ts, pid: pid, agent: agent,
                  evidence: evidence, sessionId: sessionId, workspace: workspace, advisor: advisor,
                  acknowledged: true, title: title, explain: explain, reviewId: reviewId)
    }
}

/// `explain` on a /flags row (daemon `model.FlagExplain`); the fields the
/// menu bar reads.
public struct FlagExplain: Codable, Sendable, Equatable {
    public let what: String
    public let disposition: FlagDisposition
    public let actions: [FlagExplainAction]
    public let assessment: FindingAssessmentModel?

    public init(what: String, disposition: FlagDisposition, actions: [FlagExplainAction], assessment: FindingAssessmentModel? = nil) {
        self.what = what
        self.disposition = disposition
        self.actions = actions
        self.assessment = assessment
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        what = try c.decodeIfPresent(String.self, forKey: .what) ?? ""
        disposition = try c.decode(FlagDisposition.self, forKey: .disposition)
        actions = try c.decodeIfPresent([FlagExplainAction].self, forKey: .actions) ?? []
        assessment = try c.decodeIfPresent(FindingAssessmentModel.self, forKey: .assessment)
    }

    private enum CodingKeys: String, CodingKey { case what, disposition, actions, assessment }

    /// The action the daemon recommends, if any.
    public var recommended: FlagExplainAction? {
        if let assessment {
            return actions.first { $0.id == assessment.recommendationID }
        }
        return actions.first { $0.recommended == true }
    }
}

/// Daemon-owned risk, evidence limits, review state and optional opinion.
public struct FindingAssessmentModel: Codable, Sendable, Equatable {
    public let evidenceBasis: [String]
    public let risk: String
    public let control: String
    public let residualRisk: String
    public let reviewState: String
    public let recommendationID: String?
    public let reason: String
    public let limits: [String]
    public let advice: AdvisorVerdictModel?

    enum CodingKeys: String, CodingKey {
        case risk, control, reason, limits, advice
        case evidenceBasis = "evidence_basis", residualRisk = "residual_risk"
        case reviewState = "review_state", recommendationID = "recommendation_id"
    }

    public var riskLabel: String {
        switch risk {
        case "critical": return "Critical risk"
        case "high": return "High risk"
        case "review": return "Needs review"
        case "informational": return "Informational"
        default: return "Risk unknown"
        }
    }

    public var summaryLines: [String] {
        let review = ["reviewed": "Reviewed", "unreviewed": "Unreviewed", "closed-reported": "Closure reported"][reviewState] ?? "Review state unknown"
        let residual = ["possible-exposure": "Possible exposure", "model-exposure": "Model exposure", "none-established": "No exposure established",
                        "transmission-attempt": "Transmission attempt", "external-remediation-required": "External remediation required"][residualRisk] ?? "Exposure unknown"
        let payload = evidenceBasis.contains("fingerprint-payload") || evidenceBasis.contains("pattern-payload")
        let outcome = ["blocked": payload ? "Blocked before forwarding" : "Blocked", "allowed": "Allowed", "observed-only": payload ? "Observed only; delivery unknown" : "Observed only"][control] ?? "Control outcome unknown"
        var lines = ["\(riskLabel) · \(review)", "\(residual) · \(outcome)", reason]
        if !limits.isEmpty { lines.append(limits.joined(separator: " ")) }
        if let advice { lines.append("Advisor opinion: \(advice.assessment ?? "unrated") · \(advice.rationale)") }
        return lines.filter { !$0.isEmpty }
    }
}

extension FlagModel {
    /// Preserve the detector priority when evidence cannot be classified.
    public var assessmentSeverity: Int {
        switch explain?.assessment?.risk {
        case "critical": return 3
        case "high", "review": return 2
        case "informational": return 1
        default: return severity
        }
    }
}

/// Legacy combined verdict, retained for compatibility with older daemons.
public struct FlagDisposition: Codable, Sendable, Equatable {
    /// acknowledged | benign-likely | warning | critical
    public let state: String
    public let text: String
    public let why: String

    public init(state: String, text: String, why: String) {
        self.state = state
        self.text = text
        self.why = why
    }
}

/// One served operator action with the exact request that performs it.
public struct FlagExplainAction: Codable, Sendable, Equatable, Identifiable {
    public let id: String
    public let label: String
    public let consequence: String
    public let method: String
    public let path: String
    public let body: [String: JSONValue]?
    public let recommended: Bool?

    public init(id: String, label: String, consequence: String, method: String, path: String,
                body: [String: JSONValue]? = nil, recommended: Bool? = nil) {
        self.id = id
        self.label = label
        self.consequence = consequence
        self.method = method
        self.path = path
        self.body = body
        self.recommended = recommended
    }
}

/// Any JSON value; re-encodes to the same JSON it decoded from.
public enum JSONValue: Codable, Sendable, Equatable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case object([String: JSONValue])
    case array([JSONValue])
    case null

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let i = try? c.decode(Int.self) { self = .int(i) }
        else if let d = try? c.decode(Double.self) { self = .double(d) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let s): try c.encode(s)
        case .int(let i): try c.encode(i)
        case .double(let d): try c.encode(d)
        case .bool(let b): try c.encode(b)
        case .object(let o): try c.encode(o)
        case .array(let a): try c.encode(a)
        case .null: try c.encodeNil()
        }
    }
}

public struct EventModel: Codable, Identifiable, Sendable {
    /// kind-pid-ts collided for same-second duplicates; ts carries nanoseconds
    /// from Go's RFC3339Nano, and the path/host tail separates the rest.
    public var id: String {
        "\(kind)-\(pid)-\(ts)-\(path ?? "")-\(remoteHost ?? "")\(remotePort.map(String.init) ?? "")-\(sessionId ?? "")"
    }
    public let kind: Int
    public let ts: String
    public let pid: Int32
    public let exePath: String?
    public let path: String?
    public let remoteHost: String?
    public let remotePort: Int?
    public let detail: String?
    public let sessionId: String?
    // Trace fields (P2): tool calls, model calls, turns. Nil on older daemons.
    public let tool: String?
    public let toolStatus: String?
    public let durationMs: Int?
    public let model: String?
    public let tokensIn: Int?
    public let tokensOut: Int?
    public let costUsd: Double?

    enum CodingKeys: String, CodingKey {
        case kind
        case ts
        case pid
        case exePath = "exe_path"
        case path
        case remoteHost = "remote_host"
        case remotePort = "remote_port"
        case detail
        case sessionId = "session_id"
        case tool
        case toolStatus = "tool_status"
        case durationMs = "duration_ms"
        case model
        case tokensIn = "tokens_in"
        case tokensOut = "tokens_out"
        case costUsd = "cost_usd"
    }

    public init(kind: Int, ts: String, pid: Int32, exePath: String? = nil, path: String? = nil, remoteHost: String? = nil, remotePort: Int? = nil, detail: String? = nil, sessionId: String? = nil, tool: String? = nil, toolStatus: String? = nil, durationMs: Int? = nil, model: String? = nil, tokensIn: Int? = nil, tokensOut: Int? = nil, costUsd: Double? = nil) {
        self.kind = kind
        self.ts = ts
        self.pid = pid
        self.exePath = exePath
        self.path = path
        self.remoteHost = remoteHost
        self.remotePort = remotePort
        self.detail = detail
        self.sessionId = sessionId
        self.tool = tool
        self.toolStatus = toolStatus
        self.durationMs = durationMs
        self.model = model
        self.tokensIn = tokensIn
        self.tokensOut = tokensOut
        self.costUsd = costUsd
    }
}

public struct RotateItemModel: Codable, Identifiable, Sendable {
    public let id: String
    public let category: String
    public let name: String
    public let path: String?
    public let risk: String
    public let description: String
    public let action: String

    public init(id: String, category: String, name: String, path: String? = nil, risk: String, description: String, action: String) {
        self.id = id
        self.category = category
        self.name = name
        self.path = path
        self.risk = risk
        self.description = description
        self.action = action
    }
}

public struct IncidentRemediationModel: Codable, Sendable {
    public let revision: Int
    public let evidenceRevision: String
    public let steps: [IncidentRemediationStepModel]
    enum CodingKeys: String, CodingKey {
        case revision, steps
        case evidenceRevision = "evidence_revision"
    }
    public var summary: String {
        let reported = steps.filter { $0.status == "reported" }.count
        let newer = steps.contains { $0.newerEvidence }
        return "\(reported) of \(steps.count) steps reported completed · Unverified" + (newer ? ". New evidence since a report; review again." : "")
    }
}

public struct IncidentRemediationStepModel: Codable, Sendable, Identifiable {
    public let id: String
    public let item: RotateItemModel
    public let status: String
    public let verification: String
    public let reportedAt: String?
    public let newerEvidence: Bool
    enum CodingKeys: String, CodingKey {
        case id, item, status, verification
        case reportedAt = "reported_at"
        case newerEvidence = "newer_evidence"
    }
}

public struct IncidentWorkflowModel: Codable, Sendable {
    public let status: String // "open" | "acknowledged" | "resolved"
}

public struct IncidentReportModel: Codable, Identifiable, Sendable {
    public let id: String
    public let flagId: String
    public let pid: Int32
    public let agent: String
    public let timestamp: String
    public let rule: String
    public let summary: String
    public let risk: String
    public let assessment: FindingAssessmentModel?
    public let touchedFiles: [String]
    public let connections: [String]
    public let rotateList: [RotateItemModel]
    /// Lifecycle state (open/acknowledged/resolved) — sibling key in the
    /// daemon's incident payload; nil for older daemons.
    public let workflow: IncidentWorkflowModel?
    // Aggregation (P2): one incident per rule+session+subject with a repeat
    // count; nil/1 on older daemons. The menubar shows the count so a flag
    // storm reads as one row, not N.
    public let sessionId: String?
    public let subject: String?
    public let aggregateCount: Int?
    public let lastFlagAt: String?
    /// The local advisor's plain-English account; display-only, escaped.
    public let advisorNarrative: String?

    public let remediation: IncidentRemediationModel?

    enum CodingKeys: String, CodingKey {
        case id
        case flagId = "flag_id"
        case pid
        case agent
        case timestamp
        case rule
        case summary
        case risk
        case assessment
        case touchedFiles = "touched_files"
        case connections
        case rotateList = "rotate_list"
        case workflow
        case sessionId = "session_id"
        case subject
        case aggregateCount = "aggregate_count"
        case lastFlagAt = "last_flag_at"
        case advisorNarrative = "advisor_narrative"
        case remediation
    }

    public init(id: String, flagId: String, pid: Int32, agent: String, timestamp: String, rule: String, summary: String, risk: String, touchedFiles: [String], connections: [String], rotateList: [RotateItemModel], workflow: IncidentWorkflowModel? = nil, sessionId: String? = nil, subject: String? = nil, aggregateCount: Int? = nil, lastFlagAt: String? = nil, advisorNarrative: String? = nil, remediation: IncidentRemediationModel? = nil, assessment: FindingAssessmentModel? = nil) {
        self.id = id
        self.flagId = flagId
        self.pid = pid
        self.agent = agent
        self.timestamp = timestamp
        self.rule = rule
        self.summary = summary
        self.risk = risk
        self.touchedFiles = touchedFiles
        self.connections = connections
        self.rotateList = rotateList
        self.workflow = workflow
        self.sessionId = sessionId
        self.subject = subject
        self.aggregateCount = aggregateCount
        self.lastFlagAt = lastFlagAt
        self.advisorNarrative = advisorNarrative
        self.remediation = remediation
        self.assessment = assessment
    }
}
