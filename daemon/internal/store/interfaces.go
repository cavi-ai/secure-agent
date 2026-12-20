package store

import (
	"context"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

// AuditWriter appends security audit records.
type AuditWriter interface {
	PutAudit(a AuditEntry)
}

// WorkspaceCleanupStore exposes worktree, cleanup ledger, and agent-ask
// persistence without exposing unrelated telemetry or policy methods.
type WorkspaceCleanupStore interface {
	AuditWriter
	UpsertWorktreeRepo(path, source string, at time.Time)
	SetWorktreeRepoHidden(path string, hidden bool) bool
	WorktreeRepos() []model.WorktreeRepo
	WorkspaceActivity() []model.WorkspaceActivity
	PutCleanup(e model.CleanupEntry)
	CleanupLog(limit int) ([]model.CleanupEntry, error)
	CleanupTotals(now time.Time) (model.CleanupTotals, error)
	CleanupDaily(now time.Time, days int) ([]model.CleanupDay, error)
	PutAgentAsk(a model.AgentAsk) int64
	FinishAgentAsk(a model.AgentAsk)
	AgentAsks(limit int) ([]model.AgentAsk, error)
	SessionsInWorkspace(dir string) []model.Session
	ListSessions(f SessionFilter) ([]model.Session, error)
	AdvisorVerdictsFor(subjectIDs []string, kind string) (map[string]model.AdvisorVerdict, error)
	AdvisorVerdictResultFor(subjectID, kind string) (model.AdvisorVerdict, bool, error)
}

// PolicyStore exposes guard decision, rule, path-allow, and decision-scope
// persistence without exposing unrelated telemetry or cleanup methods.
type PolicyStore interface {
	AuditWriter
	GetSessionBounded(id string) (model.Session, bool, error)
	PutGuardDecision(d GuardDecision)
	GuardPathAllowed(agent, ruleID, path string) bool
	PutGuardPathAllow(g GuardPathAllow) error
	ListGuardPathAllows(limit int) ([]GuardPathAllow, error)
	DeleteGuardPathAllow(agent, ruleID, path string) (bool, error)
	PutGuardRule(g GuardRule) error
	LookupGuardRule(agent, ruleID string) (GuardRule, bool)
	ListGuardRules(limit int) ([]GuardRule, error)
	DeleteGuardRule(agent, ruleID string) (bool, error)
	AdvisorVerdictsFor(subjectIDs []string, kind string) (map[string]model.AdvisorVerdict, error)
	PrepareDecisionScope(ctx context.Context, g model.DecisionScope) (func() error, func(), error)
	PrepareDecisionScopes(ctx context.Context, grants []model.DecisionScope) (func() error, func(), error)
	MatchDecisionScopes(requests []model.DecisionScope) bool
	ListDecisionScopes() ([]model.DecisionScope, error)
	ExplainDecisionScope(q model.DecisionScope) string
	RevokeDecisionScope(id string) error
}

// TelemetryStore exposes event, flag, incident, session, cost, and rollup
// persistence over the shared SQLite adapter.
type TelemetryStore interface {
	PutEvent(e event.Event) (WriteResult, error)
	QueryEvents(f EventFilter) ([]event.Event, error)
	PutFlag(fl model.Flag) (WriteResult, error)
	GetFlag(id string) (model.Flag, bool, error)
	QueryFlags(f FlagFilter) ([]model.Flag, error)
	PutIncident(inc model.IncidentReport) error
	GetIncident(id string) (*model.IncidentReport, error)
	GetIncidentDetail(id string) (*IncidentDetail, error)
	SetIncidentStatus(id, status, note string) (IncidentWorkflow, bool, error)
	UpsertSession(sess model.Session) error
	ListSessions(f SessionFilter) ([]model.Session, error)
	GetSessionBounded(id string) (model.Session, bool, error)
	CostReport(since, until time.Time, by string, opts CostOptions) CostReport
	RollupRange(since time.Time) []RollupPoint
	WriteGeneration() uint64
}

var (
	_ AuditWriter           = (*Store)(nil)
	_ WorkspaceCleanupStore = (*Store)(nil)
	_ PolicyStore           = (*Store)(nil)
	_ TelemetryStore        = (*Store)(nil)
)
