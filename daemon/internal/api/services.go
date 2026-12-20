package api

import (
	"github.com/cavi-ai/secure-agent/daemon/internal/clutter"
	"github.com/cavi-ai/secure-agent/daemon/internal/correlate"
	"github.com/cavi-ai/secure-agent/daemon/internal/inference"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/modelservice"
	"github.com/cavi-ai/secure-agent/daemon/internal/shellreview"
	"github.com/cavi-ai/secure-agent/daemon/internal/worktreehunter"
	"github.com/cavi-ai/secure-agent/internal/localservice"
)

// LocalModelService exposes local model service management, live inference
// monitoring, and managed runtime status.
type LocalModelService interface {
	LocalModelServices() *modelservice.Manager
	LocalInferenceMonitor() *inference.Monitor
	ManagedModelRuntime() *localservice.ManagedRuntime
}

type localModelService struct {
	managedModelStatus func() *localservice.ManagedRuntime
	modelServices      *modelservice.Manager
	localInference     *inference.Monitor
}

func newLocalModelService(d Deps) localModelService {
	return localModelService{
		managedModelStatus: d.Advisors.ManagedModel,
		modelServices:      newServiceManager(d.ConfigPath),
		localInference:     d.Inference,
	}
}

func (s *localModelService) LocalModelServices() *modelservice.Manager {
	return s.modelServices
}

func (s *localModelService) LocalInferenceMonitor() *inference.Monitor {
	return s.localInference
}

func (s *localModelService) ManagedModelRuntime() *localservice.ManagedRuntime {
	if s.managedModelStatus == nil {
		return nil
	}
	return s.managedModelStatus()
}

// CleanupService exposes clutter scanning and worktree discovery.
type CleanupService interface {
	WorktreeHunter() *worktreehunter.Hunter
	ClutterScanner() *clutter.Clutter
}

type cleanupService struct {
	clutter        *clutter.Clutter
	projectAdvisor func(model.ProjectCleanupRequest) bool
}

func newCleanupService(d Deps) cleanupService {
	return cleanupService{
		clutter:        d.Workspace.Clutter,
		projectAdvisor: d.Advisors.Project,
	}
}

func (s *cleanupService) ClutterScanner() *clutter.Clutter {
	return s.clutter
}

// WorktreeHunter returns the worktree hunter stored on worktreeHandlers so API
// does not carry duplicate or ambiguous worktrees fields.
func (a *API) WorktreeHunter() *worktreehunter.Hunter {
	return a.worktreeHandlers.worktrees
}

// SecurityService exposes policy correlation, rule lists, and shell review.
type SecurityService interface {
	PolicyCorrelator() *correlate.Correlator
	AllowlistStore() *correlate.AllowlistStore
	MuteStore() *correlate.MuteStore
	ExpectStore() *correlate.ExpectStore
}

type securityService struct {
	shellReviews *shellreview.Service
	correlator   *correlate.Correlator
	expected     *correlate.ExpectStore
	notifyRules  *correlate.NotifyRuleStore
	notifyScopes *correlate.NotifyScopeStore
}

func newSecurityService(d Deps) securityService {
	return securityService{
		shellReviews: d.Guard.ShellReviews,
		correlator:   d.Policy.Correlator,
		expected:     d.Policy.Expected,
		notifyRules:  d.Policy.NotifyRules,
		notifyScopes: d.Policy.NotifyScopes,
	}
}

func (s *securityService) PolicyCorrelator() *correlate.Correlator {
	return s.correlator
}

// AllowlistStore returns the allowlist store owned by planHandlers so API does
// not carry duplicate or ambiguous allowlist fields.
func (a *API) AllowlistStore() *correlate.AllowlistStore {
	return a.planHandlers.allowlist
}

// MuteStore returns the mute store owned by planHandlers so API does not carry
// duplicate or ambiguous mutes fields.
func (a *API) MuteStore() *correlate.MuteStore {
	return a.planHandlers.mutes
}

func (s *securityService) ExpectStore() *correlate.ExpectStore {
	return s.expected
}

var (
	_ LocalModelService = (*localModelService)(nil)
	_ CleanupService    = (*API)(nil)
	_ SecurityService   = (*API)(nil)
)
