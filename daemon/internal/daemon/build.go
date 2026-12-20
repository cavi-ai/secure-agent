package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/advisor"
	"github.com/cavi-ai/secure-agent/daemon/internal/agentask"
	"github.com/cavi-ai/secure-agent/daemon/internal/agents"
	"github.com/cavi-ai/secure-agent/daemon/internal/api"
	"github.com/cavi-ai/secure-agent/daemon/internal/bus"
	"github.com/cavi-ai/secure-agent/daemon/internal/clutter"
	"github.com/cavi-ai/secure-agent/daemon/internal/collect"
	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/connpeer"
	"github.com/cavi-ai/secure-agent/daemon/internal/correlate"
	"github.com/cavi-ai/secure-agent/daemon/internal/firewall"
	"github.com/cavi-ai/secure-agent/daemon/internal/fleet"
	"github.com/cavi-ai/secure-agent/daemon/internal/guard"
	"github.com/cavi-ai/secure-agent/daemon/internal/inference"
	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/otlp"
	"github.com/cavi-ai/secure-agent/daemon/internal/proxy"
	"github.com/cavi-ai/secure-agent/daemon/internal/redact"
	"github.com/cavi-ai/secure-agent/daemon/internal/resource"
	"github.com/cavi-ai/secure-agent/daemon/internal/safefile"
	"github.com/cavi-ai/secure-agent/daemon/internal/sensitive"
	"github.com/cavi-ai/secure-agent/daemon/internal/session"
	"github.com/cavi-ai/secure-agent/daemon/internal/shellreview"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
	"github.com/cavi-ai/secure-agent/daemon/internal/supervise"
	"github.com/cavi-ai/secure-agent/daemon/internal/sysagent"
	"github.com/cavi-ai/secure-agent/daemon/internal/taint"
	"github.com/cavi-ai/secure-agent/daemon/internal/worktreehunter"
	"github.com/cavi-ai/secure-agent/internal/localservice"
)

// Options are the composition inputs that are not part of config.Config.
type Options struct {
	// OwnerPIDVersion is the owning app's kernel audit-token process version.
	OwnerPIDVersion uint32
	// ConfigPath is where the live config was loaded from. Empty disables the
	// hot-reload watcher and the resource-policy writer (both need a path to
	// persist to).
	ConfigPath string
	// ConfigOverlayErr is the overlay problem config.LoadWithOverlay found;
	// Doctor reports it until restart.
	ConfigOverlayErr error
}

// Components is the fully-wired daemon: every subsystem built, every collector
// started. The caller owns its lifetime: wait for a shutdown trigger, then call
// Shutdown. Build is the composition root; main() is CLI parsing plus process
// lifecycle, not component construction.
type Components struct {
	sysAgent     *sysagent.Agent
	shellReviews *shellreview.Service
	cfg          config.Config
	store        *store.Store
	bus          *bus.Bus

	// started goroutines and their shutdown handles.
	drainDone      <-chan struct{}
	collectorsDone <-chan struct{}
	apiListener    net.Listener
	apiErrors      chan error
	fleetPub       *fleet.Publisher
	integrity      *integrity.Monitor
	otlp           *otlp.Exporter
	advisor        *advisorStackHolder

	deltaHub         *api.DeltaHub
	resourceEpisodes *resourceEpisodeWriter

	// run persists this run's record: running marker, stop intent, ending.
	run *RunTracker

	// initialPPID is captured at Build start so an owning app exit during
	// startup still triggers WaitForShutdown.
	initialPPID int

	cancel       context.CancelFunc
	shutdownOnce sync.Once
}

// writeCwdOverrides serializes per-project guard policies for the stdlib-only
// hook to read, beside this daemon's socket.
func writeCwdOverrides(cfg config.Config) {
	if err := config.WriteCwdOverrides(config.CwdOverridesPath(cfg), cfg.DirectoryGuard.CwdOverrides); err != nil {
		log.Printf("failed to write guard cwd overrides: %v", err)
	}
}

// Build resolves and wires every component from cfg, starting the collectors
// and servers. Returns a Components the caller shuts down. On failure it tears
// down whatever it had already built before returning the error.
func Build(parent context.Context, cfg config.Config, opts Options) (*Components, error) {
	s, err := newBuildState(parent, cfg, opts)
	if err != nil {
		return nil, err
	}
	s.recordRun()
	if err := s.openStore(); err != nil {
		return nil, err
	}
	if err := s.bindControlSocket(); err != nil {
		return nil, err
	}
	s.newBus()
	s.buildAgents()
	s.buildSessions()
	s.buildCorrelator()
	s.newPostureHooks()
	s.buildFleet()
	if err := s.buildFirewall(); err != nil {
		return nil, err
	}
	s.buildAdvisor()
	s.restoreCosts()
	s.buildSupervisor()
	s.startIngest()
	s.startResourceLoop()
	s.buildProxy()
	s.buildStatus()
	s.buildAPI()
	s.startWatchers()
	s.serveAPI()
	s.launchCollectors()

	log.Printf("secure-agentd running on unix socket %s", s.cfg.SocketPath)
	return s.c, nil
}

// buildState carries the values Build's stages share: each stage reads what
// earlier stages stored and stores what later stages read.
type buildState struct {
	integrity *integrity.Monitor
	cfg       config.Config
	opts      Options
	uiPID     int32
	ctx       context.Context
	c         *Components

	st       *store.Store
	listener net.Listener
	b        *bus.Bus

	procSource       agents.ProcSource
	localInference   *inference.Monitor
	tagger           *agents.Tagger
	resourceTracker  *resource.Tracker
	resourceEpisodes *resourceEpisodeWriter
	resourceControl  *resource.Controller
	classifier       sensitive.Classifier
	resolver         *session.Resolver

	deltaHub       *api.DeltaHub
	advisorStk     *advisorStackHolder
	allowlistStore *correlate.AllowlistStore
	muteStore      *correlate.MuteStore
	expectStore    *correlate.ExpectStore
	correlator     *correlate.Correlator
	postureHook    *postureHook
	newFlagHook    *flagHookHolder
	fleetPub       *fleet.Publisher
	fleetCfgLive   *fleetConfigHolder
	otlpExp        *otlp.Exporter
	fw             *firewallStack
	plans          *planSaver
	supReg         *supervise.Registry
	sup            *supervise.Supervisor

	// askEgress is set by buildAPI; the proxy's egress gate reads it per request.
	askEgress func(context.Context, taint.Verdict) bool

	proxyServer         *proxy.ProxyServer
	fleetOn             *atomic.Bool
	spool               *atomic.Pointer[collect.SpoolTailer]
	fileTelemetryOn     *atomic.Bool
	fileTelemetryChoice *atomic.Pointer[bool]
	lossSeen            *collect.LossSeen
	statusFn            func() api.Status

	hermes    *collect.HermesCollector
	hunter    *worktreehunter.Hunter
	sysAgent  *sysagent.Agent
	apiServer *api.API
}

// newBuildState refuses a bundled parent without its process version, then
// creates the cancelable context and the Components that Shutdown releases.
func newBuildState(parent context.Context, cfg config.Config, opts Options) (*buildState, error) {
	initialPPID := os.Getppid()
	uiPID := owningUIPID()
	if uiPID > 0 && opts.OwnerPIDVersion == 0 {
		return nil, errors.New("owning app process instance is required")
	}
	ctx, cancel := context.WithCancel(parent)
	c := &Components{cfg: cfg, initialPPID: initialPPID, cancel: cancel, apiErrors: make(chan error, 1)}
	return &buildState{cfg: cfg, opts: opts, uiPID: uiPID, ctx: ctx, c: c}, nil
}

// recordRun writes this run's record and the guard's per-project overrides.
func (s *buildState) recordRun() {
	cfg, c := s.cfg, s.c
	if path := RunRecordPath(cfg); path != "" {
		run, err := StartRun(path, os.Getpid(), time.Now)
		if err != nil {
			log.Printf("secure-agentd: run record not written: %v", err)
		}
		c.run = run
	}
	writeCwdOverrides(cfg)
}

// openStore opens the event store and raises findings about the previous run.
func (s *buildState) openStore() error {
	cfg, c := s.cfg, s.c
	st, err := store.Open(cfg.DBPath, cfg.JSONLPath)
	if err != nil {
		c.Shutdown()
		return fmt.Errorf("failed to open store: %w", err)
	}
	c.store = st
	raisePreviousRunFindings(st, c.run, bootTime, time.Now)
	recordRunStart(st, c.run)
	st.SetEventRetention(cfg.Retention.ConnEvent, cfg.Retention.Event)
	s.st = st
	return nil
}

// bindControlSocket binds the control API's unix socket; serveAPI serves it.
func (s *buildState) bindControlSocket() error {
	cfg, c := s.cfg, s.c
	listener, err := api.ListenUnixSocket(cfg.SocketPath)
	if err != nil {
		c.Shutdown()
		return fmt.Errorf("failed to bind control API: %w", err)
	}
	c.apiListener = listener
	s.listener = listener
	return nil
}

// newBus creates the event bus the collectors publish to.
func (s *buildState) newBus() {
	c := s.c
	b := bus.New(2048)
	c.bus = b
	s.b = b
}

// buildAgents creates the process source, the local inference monitor, the
// agent tagger and the resource tracker, episode writer and controller.
func (s *buildState) buildAgents() {
	cfg, c, st := s.cfg, s.c, s.st
	procSource := agents.NewProcSource()
	localInference := inference.New(cfg.NetSampleInterval)
	localInference.Identify = func(pid int32) (string, time.Time) {
		if info, ok := procSource.Info(pid); ok {
			return info.Comm, info.StartTime
		}
		return "", time.Time{}
	}
	if !cfg.LocalInference.Enabled {
		localInference = nil
	}
	tagger := agents.New(cfg, procSource)
	tagger.Refresh()
	resourceTracker, resourceEpisodes, resourceControl := buildResourceStack(cfg, st, tagger)
	c.resourceEpisodes = resourceEpisodes
	s.procSource, s.localInference, s.tagger = procSource, localInference, tagger
	s.resourceTracker, s.resourceEpisodes, s.resourceControl = resourceTracker, resourceEpisodes, resourceControl
}

// buildSessions creates the sensitive-file classifier and the session
// resolver, then repairs and reclassifies stored rows.
func (s *buildState) buildSessions() {
	cfg, st, tagger := s.cfg, s.st, s.tagger
	classifier := sensitive.New(cfg)

	// Session resolver: attributes every event to a durable session at
	// ingest (hook handshake > transcript > process tree).
	resolver := session.NewResolver(st, tagger)

	repairStoredRows(st)
	reclassifyReadFlags(st, classifier, cfg.CredentialOwners)
	s.classifier, s.resolver = classifier, resolver
}

// buildCorrelator creates the delta hub, the advisor holder, the egress
// override stores and the correlator with every hook it calls.
func (s *buildState) buildCorrelator() {
	cfg, c, st, tagger, classifier, resolver := s.cfg, s.c, s.st, s.tagger, s.classifier, s.resolver
	// Construct every correlator hook before event ingestion starts. The advisor
	// holder resolves the current subscriber after startup and on hot reload.
	deltaHub := api.NewDeltaHub()
	c.deltaHub = deltaHub
	advisorStk := &advisorStackHolder{}
	c.advisor = advisorStk
	allowlistStore, muteStore, expectStore := loadEgressOverrides(cfg)
	openReadFlags, err := st.QueryFlags(store.FlagFilter{Rule: "sensitive-read-then-connect", Unacted: true, Limit: 1024})
	if err != nil {
		log.Printf("daemon: retained read findings unavailable: %v", err)
	}
	correlator := correlate.New(tagger, classifier, cfg, correlate.Hooks{
		AllowlistOverrides: func(agent string) []string { return allowlistStore.Load()[agent] },
		Muted:              muteStore.Muted,
		Expected:           expectStore.Match,
		OnRepeat:           foldFlagRepeat(st, deltaHub),
		OpenFlag: func(id string) bool {
			f, ok, err := st.GetFlag(id)
			return err == nil && ok && !f.Acknowledged
		},
		OpenReadFlags: openReadFlags,
		OnUninspected: func(agent, host string) {
			if sub := advisorStk.Load().Sub; sub != nil {
				sub.EnqueueHost(agent, host)
			}
		},
		ScopedExpected: func(requests []model.DecisionScope, pid int32) bool {
			if len(requests) == 0 {
				return false
			}
			identity, ok := resolver.PermissionIdentity(pid, requests[0].SessionID)
			if !ok || identity.Agent != requests[0].Agent {
				return false
			}
			for i := range requests {
				requests[i].Workspace = identity.Workspace
			}
			return st.MatchDecisionScopes(requests)
		},
	})
	st.SetAllowlistSource(allowlistStore.Load)
	tagger.SetOnTagged(reattributeUntaggedFlags(st, deltaHub, time.Now))
	if n := st.RejudgeRecords(correlator.SensitiveFile); n > 0 {
		log.Printf("store: cleared the record mark on %d file rows that are not secret reads", n)
	}
	s.deltaHub, s.advisorStk, s.correlator = deltaHub, advisorStk, correlator
	s.allowlistStore, s.muteStore, s.expectStore = allowlistStore, muteStore, expectStore
}

// newPostureHooks creates the posture and new-flag hooks the API arms later.
func (s *buildState) newPostureHooks() {
	// postureHook starts once the API server exists (it owns posture).
	postureHook := newPostureHook(postureRecomputeDelay)
	// newFlagHook is armed with the API's automatic review once it exists.
	newFlagHook := &flagHookHolder{}
	s.postureHook, s.newFlagHook = postureHook, newFlagHook
}

// buildFleet loads the node identity, builds the fleet publisher and OTLP
// exporter, and sends session changes to them.
func (s *buildState) buildFleet() {
	cfg, c, resolver, deltaHub := s.cfg, s.c, s.resolver, s.deltaHub
	// Stable per-install fleet identity (used by /fleet and webhook payloads).
	// Must run before the sinks are built: they capture api.NodeID.
	api.LoadNodeID(filepath.Join(filepath.Dir(cfg.Firewall.Registry.SaltRef), "node-id"))

	fleetPub, fleetCfgLive, otlpExp := buildFleetAndOTLP(cfg)
	c.fleetPub = fleetPub
	c.otlp = otlpExp
	s.integrity = integrity.Start(s.ctx, s.st, func(n integrity.Notice) { fleetPub.Publish(fleet.EventIntegrity, n) })
	c.integrity = s.integrity
	if c.integrity != nil {
		sessions, err := s.st.ListSessions(store.SessionFilter{Limit: 128})
		if err != nil {
			log.Print("project integrity: startup sessions unavailable")
		}
		for _, sess := range sessions {
			if sess.Status != model.SessionEnded {
				c.integrity.Observe(sess)
			}
		}
	}

	// Session changes reach every consumer: the console delta stream, the
	// fleet wire (cross-node sessions), and OTLP (trace backends).
	resolver.OnSessionChange = func(sess model.Session) {
		s.integrity.Observe(sess)
		deltaHub.Publish(api.Delta{Type: "session", Data: sess})
		fleetPub.Publish(fleet.EventSession, sess)
		otlpExp.SessionSpan(sess)
	}
	s.fleetPub, s.fleetCfgLive, s.otlpExp = fleetPub, fleetCfgLive, otlpExp
}

// buildFirewall builds the firewall stack and the shell review service that
// masks with it.
func (s *buildState) buildFirewall() error {
	ctx, cfg, c, st := s.ctx, s.cfg, s.c, s.st
	var err error
	// Build the firewall before either agent receives its masking policy.
	fw := setupFirewall(cfg)
	c.shellReviews, err = shellreview.New(ctx, cfg.DirectoryGuard.ShellReview, sysAgentMask(fw.Engine), st.PutShellReview)
	if err != nil {
		c.Shutdown()
		return err
	}
	s.fw = fw
	return nil
}

// buildAdvisor stores the configured advisor stack in the holder.
func (s *buildState) buildAdvisor() {
	cfg, st, deltaHub, postureHook, fw, advisorStk := s.cfg, s.st, s.deltaHub, s.postureHook, s.fw, s.advisorStk
	// Local triage advisor (opt-in): flags/incidents are offered to it from
	// the drain loop; it never touches the enforcement path.
	advisorStk.Store(setupAdvisor(cfg, st, deltaHub, postureHook.run, sysAgentMask(fw.Engine)))
}

// restoreCosts applies the price table and restores saved plan headroom.
func (s *buildState) restoreCosts() {
	cfg, st := s.cfg, s.st
	// Operator price table from config.yaml, applied before any collector
	// emits a model call; the config watcher re-applies it on change.
	applyPricing(cfg, st)
	// Plan headroom saved by the previous run answers /costs/plans until the
	// next token_count line; the resource loop saves each change.
	plans := restorePlans(st, time.Now())
	s.plans = plans
}

// buildSupervisor creates the collector supervisor and its health registry,
// seeded with the previous run's coverage heartbeats.
func (s *buildState) buildSupervisor() {
	cfg := s.cfg
	// Supervisor with a shared health registry so /status reports each
	// collector's real state (running / restarting / abandoned). Coverage
	// heartbeats (last_produced) are carried across restarts from the state
	// file: a rebuild must not buy forty quiet minutes while the boot grace
	// hides a collector that died before the restart.
	supReg := supervise.NewRegistry()
	supReg.LoadLastProduced(loadLastProduced(cfg.DBPath))
	sup := supervise.New(supReg)
	persistLastProduced(cfg.DBPath, supReg) // seed the file so it always exists
	s.supReg, s.sup = supReg, sup
}

// startIngest starts the bus drain that correlates and persists events.
func (s *buildState) startIngest() {
	c, b, st, correlator, fleetPub, resolver := s.c, s.b, s.st, s.correlator, s.fleetPub, s.resolver
	tagger, deltaHub, otlpExp, postureHook, advisorStk, newFlagHook := s.tagger, s.deltaHub, s.otlpExp, s.postureHook, s.advisorStk, s.newFlagHook
	// Drain bus and correlate/persist (drainDone closes once every delivered
	// event has had its persistence attempted — shutdown waits for it).
	c.drainDone = runEventIngest(b.Subscribe(), ingestDeps{
		Store: st, Correlator: correlator, Fleet: fleetPub, Resolver: resolver,
		Tagger: tagger, Deltas: deltaHub, OTLP: otlpExp,
		PostureChanged: postureHook.run,
		Advisor:        func() *advisor.Subscriber { return advisorStk.Load().Sub },
		NewFlag:        newFlagHook.run,
	}).Done()
}

// startResourceLoop starts the tagger refresh and resource observation loop.
func (s *buildState) startResourceLoop() {
	// Periodic process tagger refresh: 5s while idle, 1s while agents live.
	go runResourceLoop(s.ctx, resourceLoopDeps{
		tagger: s.tagger, resolver: s.resolver, tracker: s.resourceTracker, control: s.resourceControl,
		episodes: s.resourceEpisodes, st: s.st, dbPath: s.cfg.DBPath, supReg: s.supReg, plans: s.plans,
	})
}

// buildProxy builds the egress proxy when it is enabled and gates its egress
// on the API's prompt.
func (s *buildState) buildProxy() {
	cfg, b, fw, resolver := s.cfg, s.b, s.fw, s.resolver
	var proxyServer *proxy.ProxyServer
	// The egress prompt goes through the API; buildAPI sets s.askEgress before Serve.
	if cfg.ProxyEnabled {
		proxyServer = setupProxy(cfg, b, fw.Engine)
		if proxyServer != nil {
			if len(cfg.BrokeredSecrets) > 0 {
				broker, err := proxy.LoadCredentialBroker(cfg.BrokeredSecrets)
				if err != nil {
					log.Printf("proxy: credential broker disabled due to invalid config: %v", err)
				} else {
					proxyServer.SetCredentialBroker(broker)
					log.Printf("proxy: credential broker armed for %d host(s)", len(broker.AllowedHosts()))
				}
			}
			proxyServer.SetEgressGate(egressGate(cfg, resolver).Check, func(ctx context.Context, v taint.Verdict) bool {
				return s.askEgress != nil && s.askEgress(ctx, v)
			})
		}
	}
	s.proxyServer = proxyServer
}

// buildStatus resolves the file telemetry feed and builds the /status function.
func (s *buildState) buildStatus() {
	cfg, b, proxyServer, tagger, correlator, fw := s.cfg, s.b, s.proxyServer, s.tagger, s.correlator, s.fw
	supReg, st, advisorStk := s.supReg, s.st, s.advisorStk
	// fleetOn is the one fleet_configured fact /status and /fleet serve; the
	// config watcher updates it.
	fleetOn := new(atomic.Bool)
	fleetOn.Store(fleetConfigured(cfg.Fleet.Webhooks))
	// Resolve the file-feed dependency before any status consumer starts.
	// Each daemon owns its probe and tailer; startup must not mutate a global
	// function while the API or fleet heartbeat reads it.
	// The tailer can also appear later: a collector installed after launch is
	// picked up by watchSpool (startCollectors) without a daemon restart.
	spool := new(atomic.Pointer[collect.SpoolTailer])
	fileTelemetryOn := new(atomic.Bool)
	fileTelemetryOn.Store(cfg.FileTelemetryOn())
	fileTelemetryChoice := new(atomic.Pointer[bool])
	fileTelemetryChoice.Store(cfg.FileTelemetryEnabled)
	if collect.SpoolAvailable() {
		spool.Store(newSpoolTailer(b, cfg))
	}
	// Retain the legacy acknowledgment endpoint; current producer health
	// determines recovery independently of whether history was acknowledged.
	lossSeen := new(collect.LossSeen)
	esServiceProbe := func() (collect.ESServiceSnapshot, error) {
		t := spool.Load()
		if t == nil {
			return collect.ESServiceSnapshot{}, errNoSpool
		}
		return spoolServiceProbe(t, lossSeen)()
	}

	// Supervisor with a shared health registry so /status reports each collector's
	// real state (running / restarting / abandoned) instead of a blanket "running".
	baseStatusFn := buildStatusFn(proxyServer, tagger, correlator, fw.Engine, supReg, st, time.Now(),
		func() advisor.HealthSnapshot { return advisorStk.Load().Sub.Health() },
		fleetOn.Load, esServiceProbe)
	statusFn := func() api.Status {
		status := baseStatusFn()
		status.FileTelemetryEnabled = fileTelemetryChoice.Load()
		return status
	}
	s.fleetOn, s.spool, s.fileTelemetryOn, s.fileTelemetryChoice = fleetOn, spool, fileTelemetryOn, fileTelemetryChoice
	s.lossSeen, s.statusFn = lossSeen, statusFn
}

// buildAPI builds the control API's dependencies, the API server and the
// resource executor that acts through it.
func (s *buildState) buildAPI() {
	cfg, opts, uiPID, c, st, b := s.cfg, s.opts, s.uiPID, s.c, s.st, s.b
	tagger, resolver, procSource, localInference, advisorStk := s.tagger, s.resolver, s.procSource, s.localInference, s.advisorStk
	supReg, resourceControl, fw, statusFn, correlator := s.supReg, s.resourceControl, s.fw, s.statusFn, s.correlator
	allowlistStore, muteStore, expectStore := s.allowlistStore, s.muteStore, s.expectStore
	fleetPub, fleetOn, lossSeen, otlpExp, deltaHub, proxyServer := s.fleetPub, s.fleetOn, s.lossSeen, s.otlpExp, s.deltaHub, s.proxyServer
	// Start Control API. Every dependency is resolved here, once: the API no
	// longer exposes twenty optional setters that must be called in the right
	// order after New.
	guardBroker := guard.NewBroker(time.Duration(guardBrokerMS(cfg.DirectoryGuard.PromptDeadlineMS)) * time.Millisecond)
	notifyRuleStore := correlate.NewNotifyRuleStore(filepath.Join(filepath.Dir(cfg.Firewall.Registry.SaltRef), "notify-rules.json"))
	notifyScopeStore := correlate.NewNotifyScopeStore(filepath.Join(filepath.Dir(cfg.Firewall.Registry.SaltRef), "notify-scopes.json"))

	// Peer-credential gating on the control socket: kernel-attested pid/uid per
	// connection. Owner uid gets reads, tagged agent pids may ask the guard for
	// decisions. /kill is restricted to recognized agent processes regardless of
	// caller. The owning app (the menubar that launched this daemon) is pinned
	// as the only mutating client; direct launches (ppid = shell) keep
	// owner-uid mutation so headless/ssh management still works.
	agentPIDSet := taggedPIDSet(tagger)

	retriageFuncs, hostAssessFuncs, guardAdvisor, worktreeAdvisor := buildAdvisorHooks(st, advisorStk)
	projectAdvisor := func(req model.ProjectCleanupRequest) bool {
		if sub := advisorStk.Load().Sub; sub != nil {
			return sub.EnqueueProject(req)
		}
		return false
	}
	planFuncs := buildPlanFuncs(advisorStk)

	// Hermes Agent's collector is built before the API so /doctor reads its
	// state; startCollectors runs it.
	hermes := newHermesCollector(cfg, b, supReg, resolver, tagger)
	resourcePolicyUpdater := buildResourcePolicyUpdater(opts.ConfigPath, resourceControl)

	hunter := worktreehunter.New(st, "", worktreeOptions(cfg.Worktrees))
	cleanup := clutter.New(st, "", clutterPlaces(hunter))
	asker := agentask.New(st, "")
	sysAgent := sysagent.NewPersistent(st, filepath.Join(filepath.Dir(cfg.Firewall.Registry.SaltRef), "sysagent"), sysAgentMask(fw.Engine))
	c.sysAgent = sysAgent
	sysAgent.SetConfig(cfg.SystemAgent)
	sysAgent.Recover()
	apiServer := api.New(api.Deps{
		SocketPath: cfg.SocketPath,
		ConfigPath: opts.ConfigPath,
		Inference:  localInference,
		Store:      st,
		Killer:     &realKiller{},
		Status:     statusFn,
		StopIntent: func() (time.Time, time.Time, error) { return recordStopIntent(st, c.run) },
		Firewall: api.FirewallControl{
			Engine:      fw.Engine,
			Modes:       fw.Modes,
			Reload:      fw.Reload,
			Ingest:      fw.Ingest,
			Sources:     fw.Sources,
			BaseSources: fw.BaseSources,
		},
		Resources: api.ResourceDeps{
			Snapshot:      resourceControl.Snapshot,
			Control:       resourceControl,
			PolicyUpdater: resourcePolicyUpdater,
		},
		Guard: api.GuardDeps{
			Broker:       guardBroker,
			Identity:     resolver.PermissionIdentity,
			Advisor:      guardAdvisor,
			ShellReviews: c.shellReviews,
		},
		Policy: api.PolicyDeps{
			Correlator:   correlator,
			Allowlist:    allowlistStore,
			Mutes:        muteStore,
			Expected:     expectStore,
			NotifyRules:  notifyRuleStore,
			NotifyScopes: notifyScopeStore,
		},
		Advisors: api.AdvisorDeps{
			ManagedModel: func() *localservice.ManagedRuntime {
				if status := advisorStk.Load().ManagedModel; status != nil {
					return status()
				}
				return nil
			},
			Retriage:   retriageFuncs,
			Plan:       planFuncs,
			HostAssess: hostAssessFuncs,
			Project:    projectAdvisor,
			Worktree:   worktreeAdvisor,
			Egress: func(e store.EgressEpisode) bool {
				if sub := advisorStk.Load().Sub; sub != nil {
					return sub.EnqueueEgressEpisode(e)
				}
				return false
			},
		},
		Peers: api.PeerDeps{
			Checker:      api.NewPeerChecker(),
			AgentPIDs:    agentPIDSet,
			UIPID:        uiPID,
			UIPIDVersion: opts.OwnerPIDVersion,
			IsAgentPID:   tagger.LiveAgentFamily,
		},
		Telemetry: api.TelemetryDeps{
			FleetSink:       fleetPub,
			FleetConfigured: fleetOn.Load,
			BusDrops:        b.Dropped,
			BusDropAt:       b.DroppedAt,
			BusDropping:     b.Dropping,
			LossSeen:        lossSeen,
			OTLPDropped:     otlpExp.Dropped,
			OTLPFailing:     otlpExp.Failing,
			PublishEvent:    b.Publish,
			DeltaHub:        deltaHub,
		},
		Doctor: api.DoctorDeps{
			Hermes:    hermes.Status,
			Sightings: resolver.SightedByHarness,
			Routing:   claudeRouting(proxyServer, cfg.ProxyCACertPath),
		},
		Workspace: api.WorkspaceDeps{
			ClassifierStatus: func(ctx context.Context) advisor.ClassifierHealth { return advisorStk.Load().Sub.ClassifierStatus(ctx) },
			ClassifyDiscussion: func(ctx context.Context, kind, evidence string) advisor.RoutingDecision {
				return advisorStk.Load().Sub.ClassifyDiscussion(ctx, kind, evidence)
			},
			Worktrees: hunter,
			Clutter:   cleanup,
			Asker:     asker,
			SysAgent:  sysAgent,
		},
	})
	apiServer.Integrity = s.integrity
	s.askEgress = func(ctx context.Context, v taint.Verdict) bool {
		return apiServer.ProxyEgressDecision(ctx, v.PID, v.SessionID, v.Host, v.Detail, v.Mode).Verdict == "allow"
	}

	resourceControl.SetExecutor(makeResourceExecutor(apiServer, tagger, procSource, st))
	s.hermes, s.hunter, s.sysAgent, s.apiServer = hermes, hunter, sysAgent, apiServer
}

// startWatchers starts the fleet heartbeat, the config watcher and the
// posture worker, and arms the new-flag hook.
func (s *buildState) startWatchers() {
	ctx, cfg, opts, c, apiServer, statusFn := s.ctx, s.cfg, s.opts, s.c, s.apiServer, s.statusFn
	st, tagger, fleetPub, fleetCfgLive, fleetOn, advisorStk := s.st, s.tagger, s.fleetPub, s.fleetCfgLive, s.fleetOn, s.advisorStk
	resourceControl, hunter, sysAgent, deltaHub, fw := s.resourceControl, s.hunter, s.sysAgent, s.deltaHub, s.fw
	fileTelemetryOn, fileTelemetryChoice, postureHook, newFlagHook := s.fileTelemetryOn, s.fileTelemetryChoice, s.postureHook, s.newFlagHook
	// Fleet heartbeat: posture + liveness pushed to every sink at boot, on a
	// ticker, and on posture-state transitions. Always armed — enrolling a
	// collector via config hot-reload activates it without a restart.
	startFleetHeartbeat(ctx, apiServer, statusFn, fleetPub, fleetCfgLive.Load)

	// Hot-reload: the menubar edits config.yaml on advisor/settings changes
	// and `secure-agent fleet enroll` writes fleet.webhooks; the daemon must
	// NOT require a relaunch for either. Watch the file and swap the advisor
	// stack / fleet sinks live within a poll cycle (guard modes read
	// per-request already). Started after the API server exists — the watcher
	// reports reload problems on it.
	apiServer.SetConfigBootProblem(opts.ConfigOverlayErr)
	if opts.ConfigPath != "" {
		go watchConfig(ctx, opts.ConfigPath, configWatchDeps{
			st: st, stk: advisorStk, pub: fleetPub, fleetCfg: fleetCfgLive,
			logDir: filepath.Dir(cfg.DBPath), apiServer: apiServer, resourceControl: resourceControl,
			initialConfig: &cfg, worktrees: hunter, sysAgent: sysAgent, tagger: tagger, fleetOn: fleetOn,
			shellReviews:        c.shellReviews,
			fileTelemetryOn:     fileTelemetryOn,
			fileTelemetryChoice: fileTelemetryChoice,
			deltaHub:            deltaHub, postureChanged: postureHook.run, advisorMask: sysAgentMask(fw.Engine),
		})
	}
	postureHook.start(ctx, apiServer.PublishPostureIfChanged)
	newFlagHook.fn = apiServer.NoteNewFlag
}

// serveAPI mounts the console API on the proxy port and serves the control
// API on the bound socket; an unexpected stop reaches WaitForShutdown.
func (s *buildState) serveAPI() {
	ctx, cfg, c, proxyServer, apiServer, listener := s.ctx, s.cfg, s.c, s.proxyServer, s.apiServer, s.listener
	// The browser console's telemetry fetches are same-origin with the
	// dashboard, i.e. they land on the proxy's loopback HTTP port. Serve the
	// API there behind the console token (a credential agents never receive —
	// unlike the proxy token they carry for egress), so /dashboard/ shows live
	// data instead of a wall of 407s.
	if proxyServer != nil {
		consoleToken := proxy.LoadConsoleToken(filepath.Join(filepath.Dir(cfg.Firewall.Registry.SaltRef), "console-token"))
		if consoleToken == "" {
			log.Printf("WARNING: console token unavailable; browser console API on the proxy port is disabled")
		}
		proxyServer.SetConsoleAPI(apiServer.ConsoleHandler())
	}
	go func() {
		err := apiServer.ServeListener(ctx, listener)
		if ctx.Err() == nil {
			if err == nil {
				err = fmt.Errorf("control API stopped unexpectedly")
			}
			c.apiErrors <- err
		}
	}()
}

// launchCollectors starts the supervised collectors; Shutdown waits on the
// channel it stores.
func (s *buildState) launchCollectors() {
	s.c.collectorsDone = startCollectors(s.ctx, collectorDeps{
		integrity: s.integrity,
		sup:       s.sup, supReg: s.supReg, cfg: s.cfg, b: s.b, st: s.st, tagger: s.tagger, resolver: s.resolver,
		advisorStk: s.advisorStk, proxyServer: s.proxyServer, fwEngine: s.fw.Engine, hermes: s.hermes,
		spool: s.spool, fileTelemetryOn: s.fileTelemetryOn, localInference: s.localInference, askEgress: s.askEgress,
	})
}

// WaitForShutdown blocks until ctx is cancelled, the owning parent exits,
// or the control API stops unexpectedly. API failure is returned to the owner.
// The menu bar app that launches this daemon owns its lifetime and sends
// SIGTERM on quit; if that app dies abruptly (even via SIGKILL, which cannot
// be caught by it), this process is reparented to launchd (pid 1). Watching
// for the parent change guarantees the daemon never lingers as a hidden
// background process after its owner is gone. watchParentExit returns nil when
// launched directly by pid 1 (no owning parent to outlive).
func (c *Components) WaitForShutdown(ctx context.Context) error {
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	ppid := c.initialPPID
	if ppid == 0 {
		ppid = os.Getppid()
	}
	return c.waitForStop(ctx, watchParentExit(watchCtx, ppid))
}

// waitForStop blocks until a stop trigger fires (ctx is the signal context),
// then durably writes the run's ending before returning.
func (c *Components) waitForStop(ctx context.Context, parentGone <-chan struct{}) error {
	select {
	case <-ctx.Done():
		c.endRun(RunEndingSignal)
	case <-parentGone:
		c.endRun(RunEndingParentExit)
	case err := <-c.apiErrors:
		c.endRun(RunEndingAPIFailure)
		return fmt.Errorf("control API stopped: %w", err)
	}
	return nil
}

// endRun records the first ending, retrying any failed write.
func (c *Components) endRun(cause RunEnding) {
	if c.run == nil {
		return
	}
	ending, err := c.run.Stop(cause)
	if err != nil {
		log.Printf("secure-agentd: run ending %s not recorded: %v", ending, err)
		return
	}
	log.Printf("secure-agentd: run ended: %s", ending)
}

// Shutdown stops the daemon in the order shutdown depends on: stop the
// collectors/servers, wait (bounded) for collectors' final work, close the bus
// so the drain goroutine finishes buffered events, wait for the drain, fleet webhooks and OTLP
// exporter, then release the store and episodic state. Idempotent.
func (c *Components) Shutdown() {
	c.shutdownOnce.Do(func() {
		// Keep the stop trigger's ending, or record a Build failure.
		c.endRun(RunEndingStartFailure)
		log.Println("secure-agentd shutting down...")
		if c.cancel != nil {
			c.cancel() // stop collectors, API, and the tagger loop
		}
		c.integrity.Wait()
		if c.advisor != nil {
			c.advisor.Close()
		}
		if c.sysAgent != nil {
			c.sysAgent.Close()
		}
		c.shellReviews.Close()
		if c.apiListener != nil {
			c.apiListener.Close()
		}
		if c.collectorsDone != nil {
			select {
			case <-c.collectorsDone:
			case <-time.After(3 * time.Second):
				log.Println("secure-agentd: collector shutdown timed out; final events and checkpoints may be incomplete")
			}
		}
		if c.bus != nil {
			c.bus.Close() // close the subscriber channel so the drain goroutine finishes buffered events
		}
		if c.drainDone != nil {
			select {
			case <-c.drainDone: // all delivered events persisted
			case <-time.After(2 * time.Second): // bounded: never hang shutdown on a stuck write
				log.Println("secure-agentd: drain timed out; some buffered events may be unpersisted")
			}
		}
		// Give in-flight webhook deliveries a bounded window to land — a fleet
		// collector must not lose the final events to process exit.
		if c.fleetPub != nil {
			fleetDone := make(chan struct{})
			go func() { c.fleetPub.Wait(); close(fleetDone) }()
			select {
			case <-fleetDone:
			case <-time.After(3 * time.Second):
				log.Println("secure-agentd: webhook delivery wait timed out; some deliveries may be dropped")
			}
		}
		// Flush buffered OTLP spans so the final trace batch lands. Bounded like
		// the rest: a dead endpoint must not hold shutdown open.
		if c.otlp != nil {
			otlpDone := make(chan struct{})
			go func() { c.otlp.Wait(); close(otlpDone) }()
			select {
			case <-otlpDone:
			case <-time.After(3 * time.Second):
				log.Println("secure-agentd: OTLP export wait timed out; some spans may be dropped")
			}
		}
		if c.deltaHub != nil {
			c.deltaHub.Close()
		}
		if c.resourceEpisodes != nil {
			c.resourceEpisodes.Close()
		}
		if c.store != nil {
			c.store.Close()
		}
	})
}

type realKiller struct{}

func (k *realKiller) Kill(pid int32) error {
	if pid <= 1 {
		return fmt.Errorf("refusing to kill pid %d", pid)
	}
	// Terminate politely, then force. The automated resource ladder already
	// gives a session a grace window; a manual kill must not be a worse
	// citizen than the automatic one. SIGTERM lets the process flush state and
	// release locks; a stubborn process gets SIGKILL after the grace.
	log.Printf("secure-agentd: sending SIGTERM to pid %d", pid)
	if err := syscall.Kill(int(pid), syscall.SIGTERM); err != nil {
		// Already gone (ESRCH) or not ours (EPERM): report, don't escalate.
		return err
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		time.Sleep(150 * time.Millisecond)
		if err := syscall.Kill(int(pid), 0); err != nil {
			return nil // exited
		}
	}
	log.Printf("secure-agentd: pid %d ignored SIGTERM; issuing SIGKILL", pid)
	if err := syscall.Kill(int(pid), syscall.SIGKILL); err != nil && err != syscall.ESRCH {
		return err
	}
	return nil
}

// postureRecomputeDelay is how long a posture mark waits for the rest of its
// burst before one recompute covers them all.
const postureRecomputeDelay = 250 * time.Millisecond

// postureHook moves posture recomputation off its callers: run marks posture
// dirty without blocking, and one worker recomputes after a short trailing
// delay, so a burst of flags costs one recompute and never stalls the drain
// loop. The worker starts once the API server exists (it owns posture); marks
// made before that wait for it.
type postureHook struct {
	dirty chan struct{}
	delay time.Duration
}

func newPostureHook(delay time.Duration) *postureHook {
	return &postureHook{dirty: make(chan struct{}, 1), delay: delay}
}

func (h *postureHook) run() {
	select {
	case h.dirty <- struct{}{}:
	default:
	}
}

// start runs recompute after each burst of marks until ctx ends. Marks made
// during the delay fold into that pass; a mark made during recompute starts
// another one.
func (h *postureHook) start(ctx context.Context, recompute func()) {
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-h.dirty:
			}
			timer := time.NewTimer(h.delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			select {
			case <-h.dirty:
			default:
			}
			recompute()
		}
	}()
}

// flagHookHolder defers arming the new-flag hook until the API server exists.
type flagHookHolder struct {
	fn func(model.Flag)
}

func (h *flagHookHolder) run(fl model.Flag) {
	if h.fn != nil {
		h.fn(fl)
	}
}

// coverageFilePath is where the coverage heartbeats persist, next to the
// event store: <db dir>/coverage.json.
func coverageFilePath(dbPath string) string {
	return filepath.Join(filepath.Dir(dbPath), "coverage.json")
}

// loadLastProduced reads the previous run's coverage heartbeats. Best-effort:
// a missing or corrupt file is an empty map, never a startup failure.
func loadLastProduced(dbPath string) map[string]string {
	data, err := os.ReadFile(coverageFilePath(dbPath))
	if err != nil {
		return nil
	}
	out := map[string]string{}
	if json.Unmarshal(data, &out) != nil {
		return nil
	}
	return out
}

// persistLastProduced writes the registry's coverage heartbeats for the next
// run. Best-effort and cheap (a few hundred bytes on the tagger cadence); the
// file is replaced whole, so a reader or a crash never sees a torn one.
func persistLastProduced(dbPath string, reg *supervise.Registry) {
	snap := reg.PersistLastProduced()
	if snap == nil {
		return
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}
	path := coverageFilePath(dbPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return
	}
	_ = safefile.ReplaceFile(path, data, 0o600)
}

// owningUIPID pins the bundled SecureAgent parent as the mutating client.
// Other launchers retain headless owner-uid management. ps runs once at startup.
func owningUIPID() int32 {
	ppid := os.Getppid()
	if ppid <= 1 {
		return 0
	}
	out, err := exec.Command("ps", "-p", strconv.Itoa(ppid), "-o", "comm=").Output()
	if err != nil {
		return 0
	}
	parentExe := strings.TrimSpace(string(out))
	if strings.HasSuffix(parentExe, ".app/Contents/MacOS/SecureAgent") {
		return int32(ppid)
	}
	return 0
}

func firewallStats(e *firewall.Engine) map[string]firewall.RuleStat {
	if e == nil {
		return nil
	}
	return e.Stats()
}

// taggedPIDSet adapts the tagger's pid map to the API's allowlist shape.
// Shared by peer classification and /kill restriction.
func taggedPIDSet(tg *agents.Tagger) func() map[int32]struct{} {
	return func() map[int32]struct{} {
		tagged := tg.TaggedPIDs()
		pids := make(map[int32]struct{}, len(tagged))
		for pid := range tagged {
			pids[pid] = struct{}{}
		}
		return pids
	}
}

func listActiveAgents(tg *agents.Tagger) []api.AgentSummary {
	tagged := tg.TaggedPIDs()
	res := make([]api.AgentSummary, 0, len(tagged))
	for pid, info := range tagged {
		s := api.AgentSummary{
			PID:        pid,
			Name:       info.Name,
			Kind:       info.Kind,
			ExePath:    info.ExePath,
			CWD:        info.CWD,
			PPID:       info.PPID,
			RootPID:    info.RootPID,
			RSSBytes:   info.RSSBytes,
			CPUPercent: info.CPUPercent,
			IsOrphan:   info.IsOrphan,
		}
		if !info.StartedAt.IsZero() {
			s.StartedAt = info.StartedAt.UTC().Format(time.RFC3339Nano)
		}
		res = append(res, s)
	}
	return res
}

// --- Build stages ---

// buildResourceStack primes tracker, episode writer, and controller with a
// first observation so the API never serves an empty snapshot.
func buildResourceStack(cfg config.Config, st *store.Store, tagger *agents.Tagger) (*resource.Tracker, *resourceEpisodeWriter, *resource.Controller) {
	tracker := resource.NewTracker()
	episodes := newResourceEpisodeWriter(st)
	control := resource.NewController(resourcePolicy(cfg.ResourceControl), nil)
	control.SetPolicySet(resourcePolicySet(cfg.ResourceControl))
	if err := control.SetReceiptStore(st); err != nil {
		log.Printf("resources: action history unavailable: %v", err)
	}
	now := time.Now()
	observeResources(tracker, tagger, st, now)
	control.Observe(tracker.Snapshot(), now)
	episodes.Observe(control.Snapshot())
	return tracker, episodes, control
}

// repairStoredRows re-resolves repo/branch on rows carrying the old basename
// heuristic and closes tool-call rows stranded at "running".
func repairStoredRows(st *store.Store) {
	if n := st.RepairSessionGitIdentity(session.GitInfoFor); n > 0 {
		log.Printf("sessions: re-resolved git identity on %d older rows", n)
	}
	if n := st.SweepStaleRunningCalls(time.Now().Add(-10 * time.Minute)); n > 0 {
		log.Printf("sessions: closed %d stale running tool-call rows", n)
	}
}

// reclassifyReadFlags acknowledges, with a stored reason and one audit
// entry, the open sensitive-read-then-connect flags whose read the current
// classifier no longer counts as a secret read. Returns how many it
// acknowledged.
func reclassifyReadFlags(st *store.Store, cl sensitive.Classifier, owners []config.CredentialOwner) int {
	open, err := st.QueryFlags(store.FlagFilter{Rule: "sensitive-read-then-connect", Unacted: true, Limit: math.MaxInt32})
	if err != nil {
		return 0
	}
	var weak []string
	for _, f := range open {
		if f.Severity == 3 && correlate.StoredReadConnectSeverity(f) == 2 {
			weak = append(weak, f.ID)
		}
	}
	if n := st.ReclassifyReadConnectSeverity(weak); n > 0 {
		st.PutAudit(store.AuditEntry{Action: "flag-severity-reclassify", Rule: "sensitive-read-then-connect", Detail: fmt.Sprintf("%d retained findings changed to review severity: recorded evidence does not establish a read followed by a direct or descendant connection", n)})
	}

	ids := correlate.StaleReadFlagIDs(open, cl, owners)
	if len(ids) == 0 {
		return 0
	}
	n := st.AcknowledgeFlagsReason(ids, correlate.ReclassifiedReadReason)
	st.PutAudit(store.AuditEntry{
		Action: "flag-reclassify",
		Rule:   "sensitive-read-then-connect",
		Detail: fmt.Sprintf("%d flags acknowledged: %s", n, correlate.ReclassifiedReadReason),
	})
	log.Printf("flags: acknowledged %d sensitive-read-then-connect flags whose read is no longer a secret read", n)
	return n
}

// buildFleetAndOTLP constructs the fleet webhook fan-out and the OTLP
// exporter (nil when unconfigured).
func buildFleetAndOTLP(cfg config.Config) (*fleet.Publisher, *fleetConfigHolder, *otlp.Exporter) {
	pub := fleet.NewPublisher()
	pub.ReplaceSinks(buildFleetSinks(cfg.Fleet, filepath.Dir(cfg.DBPath)))
	cfgLive := &fleetConfigHolder{}
	cfgLive.Store(cfg.Fleet)
	exp := otlp.New(otlp.Config{
		Endpoint: cfg.OTLP.Endpoint,
		Headers:  cfg.OTLP.Headers,
		Service:  cfg.OTLP.Service,
		Labels:   cfg.OTLP.Labels,
	}, api.NodeID, api.Version)
	return pub, cfgLive, exp
}

// resourceLoopDeps are the values runResourceLoop reads on each tick.
type resourceLoopDeps struct {
	tagger   *agents.Tagger
	resolver *session.Resolver
	tracker  *resource.Tracker
	control  *resource.Controller
	episodes *resourceEpisodeWriter
	st       *store.Store
	dbPath   string
	supReg   *supervise.Registry
	plans    *planSaver
}

// runResourceLoop: tagger refresh (5s idle, 1s under agents), session sweep,
// resource observe, heartbeat and plan headroom persist.
func runResourceLoop(ctx context.Context, d resourceLoopDeps) {
	tagger, resolver, tracker, control, episodes := d.tagger, d.resolver, d.tracker, d.control, d.episodes
	st, dbPath, supReg, plans := d.st, d.dbPath, d.supReg, d.plans
	timer := time.NewTimer(agents.RefreshInterval(tagger.Any()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			tagger.Refresh()
			now := time.Now()
			resolver.Sweep()
			observeResources(tracker, tagger, st, now)
			control.Observe(tracker.Snapshot(), now)
			episodes.Observe(control.Snapshot())
			persistLastProduced(dbPath, supReg)
			plans.save()
			timer.Reset(agents.RefreshInterval(tagger.Any()))
		}
	}
}

// loadEgressOverrides creates persisted policy readers without mutating a
// running correlator. Hooks capture these readers at construction.
func loadEgressOverrides(cfg config.Config) (*correlate.AllowlistStore, *correlate.MuteStore, *correlate.ExpectStore) {
	stateDir := filepath.Dir(cfg.Firewall.Registry.SaltRef)
	return correlate.NewAllowlistStore(filepath.Join(stateDir, "allowlist-overrides.json")),
		correlate.NewMuteStore(filepath.Join(stateDir, "muted.json")),
		correlate.NewExpectStore(filepath.Join(stateDir, "expected.json"))
}

// buildAdvisorHooks wires the advisor-facing API closures; each resolves
// the subscriber per call (hot-reload swaps the stack).
func buildAdvisorHooks(st *store.Store, advisorStk *advisorStackHolder) (*api.RetriageFuncs, *api.HostAssessFuncs, func(model.GuardAssessmentRequest), func(model.WorktreeAdviceRequest) bool) {
	// Re-triage: look up the stored flag, enqueue through the CURRENT stack.
	retriage := &api.RetriageFuncs{
		LookupFlag: func(id string) (model.Flag, bool) {
			f, ok, err := st.GetFlag(id)
			return f, ok && err == nil
		},
		Enqueue: func(fl model.Flag) bool {
			if sub := advisorStk.Load().Sub; sub != nil {
				return sub.RetriageFlag(fl)
			}
			return false
		},
	}
	// On-demand host assessment: the console turns "what is this IP?" into
	// an advisor verdict the operator can act on. A cached verdict answers
	// immediately; a fresh assessment is queued so repeated clicks never
	// flood the model.
	hostAssess := &api.HostAssessFuncs{
		GetVerdict: func(agent, host string) (model.AdvisorVerdict, bool) {
			v, ok, err := st.AdvisorVerdictResultFor("host:"+agent+"|"+host, "host")
			return v, ok && err == nil
		},
		Enqueue: func(agent, host string) bool {
			if sub := advisorStk.Load().Sub; sub != nil {
				sub.EnqueueHost(agent, host)
				return true
			}
			return false
		},
	}
	// Guard advisor: each newly blocked prompt is offered for a
	// recommendation the operator reads before deciding. Advisory only —
	// the broker still blocks for the human; this never resolves a prompt.
	guardAdvisor := func(req model.GuardAssessmentRequest) {
		if sub := advisorStk.Load().Sub; sub != nil {
			sub.EnqueueGuard(req)
		}
	}
	// Worktree notes: queued on request through the current stack; false
	// when the advisor is off or its queue is full.
	worktreeAdvisor := func(req model.WorktreeAdviceRequest) bool {
		if sub := advisorStk.Load().Sub; sub != nil {
			return sub.EnqueueWorktree(req)
		}
		return false
	}
	return retriage, hostAssess, guardAdvisor, worktreeAdvisor
}

// buildResourcePolicyUpdater: nil without a config file (tests).
func buildResourcePolicyUpdater(configPath string, resourceControl *resource.Controller) func(config.ResourceControlConfig) error {
	if configPath == "" {
		return nil
	}
	return func(next config.ResourceControlConfig) error {
		if err := config.WriteResourceControl(configPath, next); err != nil {
			return err
		}
		resourceControl.SetPolicySet(resourcePolicySet(next))
		return nil
	}
}

// makeResourceExecutor revalidates attribution and live start identity before
// process calls, narrowing the PID reuse window. Every attempt is audited.
func makeResourceExecutor(apiServer *api.API, tagger *agents.Tagger, procSource agents.ProcSource, st *store.Store) func(resource.ControlAction) error {
	return func(action resource.ControlAction) error {
		var affected int
		baseline := tagger.TaggedPIDs()
		revalidate := func(pid int32) error {
			original, ok := baseline[pid]
			if !ok {
				return fmt.Errorf("pid %d left the recognized session", pid)
			}
			fresh, ok := tagger.TaggedPIDs()[pid]
			if !ok || !fresh.StartedAt.Equal(original.StartedAt) {
				return fmt.Errorf("pid %d identity changed before intervention", pid)
			}
			live, ok := procSource.Info(pid)
			if !ok || original.StartedAt.IsZero() || !live.StartTime.Equal(original.StartedAt) {
				return fmt.Errorf("pid %d identity changed before intervention", pid)
			}
			return nil
		}
		err := applyResourceProcessAction(action, baseline, func(action resource.ControlAction) error {
			expectedStarts := make(map[int32]time.Time)
			rootPID := action.RootPID
			if rootPID == 0 {
				if target, ok := baseline[action.TargetPID]; ok {
					rootPID = normalizedActionRoot(target)
				}
			}
			for pid, info := range baseline {
				if normalizedActionRoot(info) == rootPID {
					if err := revalidate(pid); err != nil {
						return err
					}
					expectedStarts[pid] = info.StartedAt
				}
			}
			killed, killErr := apiServer.TerminateAgentTreeVerified(action.TargetPID, action.TargetStartedAt.Format(time.RFC3339Nano), expectedStarts)
			affected = len(killed)
			return killErr
		}, func(pid int32, signal syscall.Signal) error {
			if err := revalidate(pid); err != nil {
				return err
			}
			if err := syscall.Kill(int(pid), signal); err == nil {
				affected++
				return nil
			} else {
				return err
			}
		}, func(pid int32, nice int) error {
			if err := revalidate(pid); err != nil {
				return err
			}
			current, err := syscall.Getpriority(syscall.PRIO_PROCESS, int(pid))
			if err != nil {
				return err
			}
			if current >= nice {
				affected++
				return nil
			}
			if err := syscall.Setpriority(syscall.PRIO_PROCESS, int(pid), nice); err == nil {
				affected++
				return nil
			} else {
				return err
			}
		})
		if err != nil && action.Kind == string(resource.ActionTerminate) && affected > 0 {
			err = &resource.PartialActionError{Cause: err}
		}
		detail := fmt.Sprintf("session=%s root_pid=%d action=%s processes=%d", action.SessionKey, action.RootPID, action.Kind, affected)
		if err != nil {
			detail += " error=" + err.Error()
		}
		auditAction := "resource-intervention"
		if action.Kind == string(resource.ActionTerminate) {
			auditAction = "resource-containment"
		}
		st.PutAudit(store.AuditEntry{Action: auditAction, Rule: action.Name, ToMode: action.Kind, Detail: detail})
		return err
	}
}

// collectorDeps are the values the supervised collectors read.
type collectorDeps struct {
	integrity       *integrity.Monitor
	sup             *supervise.Supervisor
	supReg          *supervise.Registry
	cfg             config.Config
	b               *bus.Bus
	st              *store.Store
	tagger          *agents.Tagger
	resolver        *session.Resolver
	advisorStk      *advisorStackHolder
	proxyServer     *proxy.ProxyServer
	fwEngine        *firewall.Engine
	hermes          *collect.HermesCollector
	spool           *atomic.Pointer[collect.SpoolTailer]
	fileTelemetryOn *atomic.Bool
	localInference  *inference.Monitor
	askEgress       func(context.Context, taint.Verdict) bool
}

// startCollectors launches the supervised collectors. File telemetry is the
// spool tail of the root ES collector (the LaunchDaemon, or a developer's
// `secure-agentd -es-collector` run as root); without a spool it is degraded,
// not crash-looped, and starts when the spool appears.
func startCollectors(ctx context.Context, d collectorDeps) <-chan struct{} {
	sup, supReg, cfg, b, st := d.sup, d.supReg, d.cfg, d.b, d.st
	proxyServer, spool, fileTelemetryOn, advisorStk := d.proxyServer, d.spool, d.fileTelemetryOn, d.advisorStk
	var workers sync.WaitGroup
	run := func(name string, fn func(context.Context) error) {
		workers.Go(func() { sup.Run(ctx, name, fn) })
	}
	if proxyServer != nil {
		run("proxyserver", func(c context.Context) error {
			return proxyServer.Serve(c)
		})
	}

	tailSpool := func(t *collect.SpoolTailer) {
		if fileTelemetryOn != nil {
			t.Enabled = fileTelemetryOn.Load
		}
		if d.tagger != nil {
			t.OnLineage = d.tagger.NoteLineage
		}
		st.TrackFileFeed()
		run("eslogger", func(c context.Context) error {
			t.OnProduce = func() { supReg.MarkProduced("eslogger") }
			return t.Run(c)
		})
		log.Printf("file telemetry: tailing privileged ES collector spool")
	}
	switch {
	case spool.Load() != nil:
		tailSpool(spool.Load())
	default:
		log.Printf("file telemetry unavailable: ES requires a privileged collector (install it from Settings); transcript + network signals still active; starts when the collector's spool appears")
		workers.Go(func() {
			watchSpool(ctx, spoolWatchInterval, collect.SpoolAvailable, func() {
				t := newSpoolTailer(b, cfg)
				spool.Store(t)
				tailSpool(t)
			})
		})
	}

	startNetworkCollectors(d, run)
	startTranscriptCollectors(d, run)

	workers.Go(func() { advisorStk.Run(ctx, sup) })
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	return done
}

// startNetworkCollectors runs the socket sampler and, with local inference
// enabled, its gateways and endpoint monitor.
func startNetworkCollectors(d collectorDeps, run func(string, func(context.Context) error)) {
	cfg, b, tagger, resolver, supReg := d.cfg, d.b, d.tagger, d.resolver, d.supReg
	localInference, fwEngine, askEgress := d.localInference, d.fwEngine, d.askEgress
	run("netsampler", func(c context.Context) error {
		ns := collect.NewNetSampler(b, tagger, cfg.NetSampleInterval, nil)
		if localInference != nil {
			ns.OnSnapshot = func(snapshot collect.SocketSnapshot) {
				connections := make([]inference.Connection, 0, len(snapshot.Connections))
				for _, s := range snapshot.Connections {
					connections = append(connections, inference.Connection{PID: s.PID, LocalAddress: net.JoinHostPort(s.LocalHost, strconv.Itoa(s.LocalPort)), RemoteAddress: net.JoinHostPort(s.Host, strconv.Itoa(s.Port))})
				}
				localInference.ObserveConnections(connections, snapshot.State)
			}
		}
		ns.OnProduce = func() { supReg.MarkProduced("netsampler") }
		return ns.Run(c)
	})
	if localInference != nil {
		for i, gatewayConfig := range cfg.LocalInference.Gateways {
			localInference.GatewayStatus(gatewayConfig, "configured")
			run(fmt.Sprintf("inference-gateway-%d", i+1), func(c context.Context) error {
				identify := func(ctx context.Context, remote string) (int32, string) {
					pid, err := connpeer.PID(ctx, remote, inferenceClientPID)
					if err != nil {
						return 0, ""
					}
					if identity, ok := resolver.PermissionIdentity(pid, ""); ok {
						return pid, identity.SessionID
					}
					return pid, ""
				}
				gate := egressGate(cfg, resolver)
				policy, err := inferenceRequestPolicy(fwEngine, gate, askEgress, b.Publish, identify)
				if err != nil {
					localInference.GatewayStatus(gatewayConfig, "unavailable")
					return err
				}
				gateway, err := inference.NewGateway(gatewayConfig, localInference, policy)
				if err != nil {
					localInference.GatewayStatus(gatewayConfig, "unavailable")
					return err
				}
				gateway.Identify = identify
				return gateway.Serve(c)
			})
		}
		run("local-inference", func(c context.Context) error {
			return localInference.Run(c, func() []string {
				targets := append([]string{}, cfg.LocalInference.Endpoints...)
				targets = append(targets, cfg.Advisor.Endpoint, cfg.Advisor.ClassifierEndpoint, cfg.SystemAgent.Endpoint, cfg.DirectoryGuard.ShellReview.Endpoint, "http://127.0.0.1:11434")
				for _, gateway := range cfg.LocalInference.Gateways {
					targets = append(targets, gateway.Upstream, "http://"+gateway.Listen)
				}
				return targets
			})
		})
	}
}

// startTranscriptCollectors runs the transcript scanner and the opencode,
// openclaw and Hermes pollers.
func startTranscriptCollectors(d collectorDeps, run func(string, func(context.Context) error)) {
	cfg, b, st, tagger, resolver, supReg := d.cfg, d.b, d.st, d.tagger, d.resolver, d.supReg
	fwEngine, hermes := d.fwEngine, d.hermes
	home, _ := os.UserHomeDir()
	st.TrackHookIngestion()
	run("transcript", func(c context.Context) error {
		ts := collect.NewTranscriptScanner(b, transcriptTailTargets(home, cfg.JSONLPath))
		if d.integrity.ClaimsEnabled() {
			ts.OnClaim = d.integrity.Claim
			ts.AcceptsClaim = d.integrity.AcceptsClaim
			// Keep inference off the scanner's checkpoint path. At most one
			// advisory request is in flight and no final text is queued.
			busy := make(chan struct{}, 1)
			ts.OnUnbound = func(id, text string, at time.Time) {
				if d.advisorStk == nil || !d.integrity.UsesClassifier(id) {
					return
				}
				select {
				case busy <- struct{}{}:
				default:
					return
				}
				go func() {
					defer func() { <-busy }()
					result := d.advisorStk.Load().Sub.ClassifyDiscussion(c, "integrity", text)
					if result.Available && result.Confidence >= 0.9 && (result.Choice == "reported_success" || result.Choice == "reported_failure") && d.integrity.UsesClassifier(id) {
						d.integrity.Claim(id, integrity.Claim{At: at, Advisory: "inferred_" + result.Choice})
					}
				}()
			}
		}
		ts.OnHookAccepted = st.NoteHookAccepted
		ts.OnHookRejected = st.NoteHookRejected
		ts.OnHookForwarder = st.NoteHookForwarder
		ts.OffsetStatePath = filepath.Join(filepath.Dir(cfg.DBPath), "transcript-offsets.json")
		ts.OnCheckpointWrite = st.NoteTranscriptCheckpointWrite
		ts.ExtraTargets = func() []string { return codexSessionTargets(tagger, home) }
		ts.OnProduce = func() { supReg.MarkProduced("transcript") }
		ts.OnHandshake = func(h collect.Handshake) {
			hts, _ := time.Parse(time.RFC3339Nano, h.TS)
			resolver.HandleHandshake(session.Handshake{
				SessionID: h.SessionID, Harness: h.Harness, Workspace: h.Workspace,
				Repo: h.Repo, Branch: h.Branch, PID: h.PID, TS: hts,
			})
		}
		ts.OnSessionSeen = transcriptSighting(resolver)
		// A codex process holds its rollout open: the open-file probe joins
		// the rollout's session to that process's tree.
		joiner := &collect.RolloutJoiner{
			PIDs:       func() []int32 { return codexPIDs(tagger) },
			Probe:      collect.OpenRolloutFiles,
			SessionFor: ts.SessionForPath,
			Join:       resolver.JoinTranscriptPID,
		}
		joinCtx, cancelJoin := context.WithCancel(c)
		joinDone := make(chan struct{})
		go func() { defer close(joinDone); _ = joiner.Run(joinCtx) }()
		defer func() { cancelJoin(); <-joinDone }()
		// Transcript lines get the firewall's known-secret and typed-pattern
		// scan; a nil engine keeps the redact fallback (and avoids a typed-nil
		// interface).
		if fwEngine != nil {
			ts.TextScanner = fwEngine
		}
		return ts.Run(c)
	})

	// opencode keeps no JSONL transcripts — its trace lives in a SQLite DB,
	// so it is polled separately (read-only, watermarked). Absent DB → the
	// collector simply produces nothing and the coverage signal says so.
	oc := collect.NewOpencodeCollector(b, "", 0)
	oc.StatePath = filepath.Join(filepath.Dir(cfg.DBPath), "opencode-watermark.json")
	oc.OnCheckpointWrite = st.NoteOpencodeCheckpointWrite
	oc.OnProduce = func() { supReg.MarkProduced("opencode") }
	oc.OnPoll = func(src string, wm int64) { supReg.MarkPolled("opencode", src, wm) }
	oc.OnSessionSeen = transcriptSighting(resolver)
	run("opencode", func(c context.Context) error {
		return oc.Run(c)
	})

	// openclaw keeps its conversations in lcm.db (SQLite) in its state
	// directory, polled the same way (read-only, watermarked). The directory
	// comes from openclaw_home, the environment, ~/.openclaw, or a running
	// openclaw process's executable path; none found → a silent no-op that
	// keeps looking. The watermark persists beside the store so history is
	// read once.
	ocl := collect.NewOpenclawCollector(b, "", 0)
	ocl.Configured = cfg.OpenclawHome
	ocl.StatePath = filepath.Join(filepath.Dir(cfg.DBPath), "openclaw-watermark.json")
	ocl.ProcessExes = func() []string { return harnessExes(tagger, "openclaw") }
	ocl.OnProduce = func() { supReg.MarkProduced("openclaw") }
	ocl.OnPoll = func(src string, wm int64) { supReg.MarkPolled("openclaw", src, wm) }
	ocl.OnSessionSeen = transcriptSighting(resolver)
	ocl.OnSessionEnded = resolver.EndTranscriptSession
	run("openclaw", func(c context.Context) error {
		return ocl.Run(c)
	})

	run("hermes", func(c context.Context) error {
		return hermes.Run(c)
	})
}

// spoolWatchInterval is how often a daemon without file telemetry checks for
// a privileged collector installed after launch.
const spoolWatchInterval = 10 * time.Second

var errNoSpool = errors.New("file telemetry is not spool-based")

// watchSpool calls start once, when available first reports true; it stops
// when ctx ends.
func watchSpool(ctx context.Context, every time.Duration, available func() bool, start func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if available() {
				start()
				return
			}
		}
	}
}

// newHermesCollector builds the Hermes Agent poller: state.db and every
// profile's state.db under the configured or discovered Hermes root, read-only
// and watermarked (the watermarks persist beside the store); none found → a
// silent no-op that keeps looking.
func newHermesCollector(cfg config.Config, b *bus.Bus, supReg *supervise.Registry, resolver *session.Resolver, tagger *agents.Tagger) *collect.HermesCollector {
	h := collect.NewHermesCollector(b, 0)
	h.Configured = cfg.HermesHome
	h.ProcessExes = func() []string { return harnessExes(tagger, "hermes") }
	h.LoginEnv = collect.LoginShellEnv("HERMES_STATE_DIR", "HERMES_HOME")
	h.StatePath = filepath.Join(filepath.Dir(cfg.DBPath), "hermes-watermark.json")
	h.OnProduce = func() { supReg.MarkProduced("hermes") }
	h.OnPoll = func(src string, wm int64) { supReg.MarkPolled("hermes", src, wm) }
	see := transcriptSighting(resolver)
	h.OnSessionSeen = func(s collect.HermesSighting) {
		see(collect.TraceSession{
			ID: s.ID, Harness: "hermes", Workspace: s.Workspace,
			Repo: s.Repo, Branch: s.Branch, ParentID: s.ParentID, At: s.At,
		})
	}
	h.OnSessionEnded = resolver.EndTranscriptSession
	return h
}

// transcriptSighting hands each transcript sighting, with its harness,
// origin, repo, branch and parent, to the session resolver.
func transcriptSighting(resolver *session.Resolver) func(collect.TraceSession) {
	return func(s collect.TraceSession) {
		resolver.NoteTranscriptSighting(session.TranscriptSighting{
			ID: s.ID, Harness: s.Harness, Workspace: s.Workspace,
			Repo: s.Repo, Branch: s.Branch, ParentID: s.ParentID, Origin: s.Origin, TS: s.At,
		})
	}
}

// codexPIDs lists the live pids the tagger names codex.
func codexPIDs(tagger *agents.Tagger) []int32 {
	var out []int32
	for pid, info := range tagger.TaggedPIDs() {
		if info.Name == "codex" {
			out = append(out, pid)
		}
	}
	return out
}

// harnessExes supplies tagged process paths for state directory discovery.
func harnessExes(tagger *agents.Tagger, harness string) []string {
	var out []string
	if tagger == nil {
		return out
	}
	for _, info := range tagger.TaggedPIDs() {
		if info.Name == harness && info.ExePath != "" {
			out = append(out, info.ExePath)
		}
	}
	return out
}

// newSpoolTailer tails the privileged collector's spool, keeping its read
// position beside the store so a restart resumes it.
func newSpoolTailer(b *bus.Bus, cfg config.Config) *collect.SpoolTailer {
	t := collect.NewSpoolTailer(b)
	t.StatePath = filepath.Join(filepath.Dir(cfg.DBPath), "spool-position.json")
	return t
}

// spoolServiceProbe wraps collect.ESServiceState with the live tailer's
// drain stats, so a flooding writer (garbage lines drowning the per-tick
// budget) reads as a posture/doctor failure even while the root service and
// the tailer's own produce-heartbeat both look healthy.
func spoolServiceProbe(t *collect.SpoolTailer, seen *collect.LossSeen) func() (collect.ESServiceSnapshot, error) {
	return func() (collect.ESServiceSnapshot, error) {
		snap, err := collect.ESServiceState()
		if err != nil {
			return snap, err
		}
		stats := t.Stats()
		snap.BytesLost = stats.BytesLost
		snap.LossCause = stats.LossCause
		if lostAt := stats.LostAt; !lostAt.IsZero() {
			snap.LostAt = &lostAt
			snap.Losing = stats.Losing
		}
		snap.Flooding = !stats.FloodSince.IsZero()
		if since := stats.FloodSince; !since.IsZero() {
			snap.FloodingSince = &since
		}
		snap.UnparsedShare = unparsedShare(stats)
		snap.BytesSkipped = stats.BytesSkipped
		if newest := stats.NewestEvent; !newest.IsZero() {
			snap.NewestEventAt = &newest
		}
		snap.LagSeconds = int64(stats.Lag / time.Second)
		return snap, nil
	}
}

// unparsedShare is the fraction of lines in the tailer's last drain that did
// not parse; 0 when the tailer has not drained anything yet.
func unparsedShare(s collect.SpoolStats) float64 {
	if s.Lines == 0 {
		return 0
	}
	return float64(s.Lines-s.Parsed) / float64(s.Lines)
}

// buildPlanFuncs connects /advisor/plan to the CURRENT advisor stack (config
// hot-reload swaps it); a nil subscriber reads as "advisor off".
func buildPlanFuncs(advisorStk *advisorStackHolder) *api.PlanFuncs {
	return &api.PlanFuncs{
		Enqueue: func(r advisor.PlanRequest) bool {
			if sub := advisorStk.Load().Sub; sub != nil {
				return sub.EnqueuePlan(r)
			}
			return false
		},
		Pending: func(subject string) bool {
			if sub := advisorStk.Load().Sub; sub != nil {
				return sub.PlanPending(subject)
			}
			return false
		},
		Ready: func() (bool, string) {
			sub := advisorStk.Load().Sub
			if sub == nil {
				return false, "the local advisor is off: enable it in Settings → Advisor"
			}
			if h := sub.Health(); h.CircuitOpen {
				return false, "the local advisor is paused after repeated failures: " + h.LastError
			}
			return true, ""
		},
	}
}

// sysAgentMask masks secrets in system agent text with the firewall's typed
// patterns and registered fingerprints; without an engine, the built-in
// token patterns.
func sysAgentMask(eng *firewall.Engine) func(string) (string, bool) {
	if eng != nil {
		return eng.Mask
	}
	return func(s string) (string, bool) { return redact.Scrub(s), true }
}

// clutterPlaces lists what the cleanup inventory searches: every repository
// the worktree hunter knows and each of its worktrees whose directory
// exists (orphans included; their files are the only copy).
func clutterPlaces(h *worktreehunter.Hunter) func(context.Context) []clutter.Place {
	return func(ctx context.Context) []clutter.Place {
		var out []clutter.Place
		for _, r := range h.Report(ctx, false).Repos {
			if r.Error == "" && !r.Bare {
				out = append(out, clutter.Place{Path: r.Path, Project: r.Path})
			}
			for _, w := range r.Worktrees {
				if w.State == worktreehunter.StateMain || w.State == worktreehunter.StatePrune {
					continue
				}
				out = append(out, clutter.Place{Path: w.Path, Project: r.Path, Worktree: w.Path})
			}
		}
		return out
	}
}
