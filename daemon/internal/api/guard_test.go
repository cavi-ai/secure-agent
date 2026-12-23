package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/advisor"
	"github.com/cavi-ai/secure-agent/daemon/internal/event"
	"github.com/cavi-ai/secure-agent/daemon/internal/guard"
	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/daemon/internal/store"
)

// The advisor's recommendation is attached to /guard/pending once it lands,
// keyed by the same coordinates as the prompt. Advisory only: the prompt is
// still unresolved (the human decides).
func TestGuardPendingAttachesAdvisorAdvice(t *testing.T) {
	st := testStore(t)

	a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(5 * time.Second), Advisor: func(req model.GuardAssessmentRequest) {
		st.PutAdvisorVerdict(advisor.GuardSubjectID(req.Agent, req.RuleID, req.Path, req.Tool), "guard",
			model.AdvisorVerdict{Assessment: "malicious", Confidence: 0.9, Rationale: "exfiltration shape"})
	}}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() {
		cancel()
		<-done
	})
	// A blocked decision creates the pending prompt (and blocks; run async).
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodPost, "/guard/decision",
			strings.NewReader(`{"agent":"claude","tool":"Read","path":"/x/.env","rule_id":"env-files"}`)).WithContext(ctx)
		a.handleGuardDecision(httptest.NewRecorder(), req)
	}()
	// Wait for the prompt to register, then read /guard/pending.
	deadline := time.Now().Add(2 * time.Second)
	var pending []guard.Pending
	for time.Now().Before(deadline) {
		rec := httptest.NewRecorder()
		a.handleGuardPending(rec, httptest.NewRequest(http.MethodGet, "/guard/pending", nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &pending); err == nil && len(pending) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(pending) != 1 {
		t.Fatalf("pending = %d, want 1", len(pending))
	}
	if pending[0].Advisor == nil {
		t.Fatal("advisor advice not attached to the pending prompt")
	}
	if pending[0].Advisor.Assessment != "malicious" {
		t.Fatalf("advisor = %+v", pending[0].Advisor)
	}
	// The prompt is still pending — advice never resolves it.
	a.guardBroker.Resolve(pending[0].ID, guard.Decision{Verdict: "deny", Scope: "once"})
	<-done
}

func TestGuardOutcomePersistence(t *testing.T) {
	cases := []struct{ name, setup, verdict, scope string }{
		{"cached", "cached", "deny", "always"},
		{"per-path", "path", "allow", "always"},
		{"operator", "operator", "allow", "once"},
		{"timeout", "timeout", "deny", "once"},
		{"queue-full", "full", "deny", "once"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := testStore(t)
			now := time.Now()
			st.UpsertSession(model.Session{ID: "session-1", Harness: "claude", StartedAt: now, LastSeenAt: now})

			brokerTimeout := 25 * time.Millisecond
			if tc.setup == "full" || tc.setup == "operator" {
				brokerTimeout = time.Second
			}

			a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(brokerTimeout)}})
			if tc.setup == "cached" {
				st.PutGuardRule(store.GuardRule{Agent: "claude", RuleID: "cloud-creds", Decision: "deny"})
			}
			if tc.setup == "path" {
				st.PutGuardPathAllow(store.GuardPathAllow{Agent: "claude", RuleID: "cloud-creds", Path: "/secret"})
			}
			if tc.setup == "full" {
				for i := 0; i < guard.MaxWaiters; i++ {
					p := guard.Pending{ID: fmt.Sprintf("fill-%d", i), Agent: "claude", RuleID: "rule", Path: fmt.Sprintf("/p-%d", i)}
					go a.guardBroker.Request(context.Background(), p)
				}
				deadline := time.Now().Add(time.Second)
				for len(a.guardBroker.Pending()) < guard.MaxWaiters && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				if len(a.guardBroker.Pending()) != guard.MaxWaiters {
					t.Fatal("queue did not fill")
				}
			}
			rec := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				req := httptest.NewRequest(http.MethodPost, "/guard/decision", strings.NewReader(`{"agent":"claude","tool":"Read","path":"/secret","rule_id":"cloud-creds","session_id":"session-1"}`))
				a.handleGuardDecision(rec, req)
				close(done)
			}()
			if tc.setup == "operator" {
				deadline := time.Now().Add(time.Second)
				for len(a.guardBroker.Pending()) == 0 && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
				pending := a.guardBroker.Pending()
				if len(pending) != 1 {
					t.Fatal("prompt did not queue")
				}
				a.guardBroker.Resolve(pending[0].ID, guard.Decision{Verdict: "allow", Scope: "once"})
			}
			<-done
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			rows := guardDecisionRows(t, st, "session-1", 10)
			if len(rows) != 1 {
				t.Fatalf("rows=%+v, want one", rows)
			}
			row := rows[0]
			if row.SessionID != "session-1" || row.RuleID != "cloud-creds" || row.Verdict != tc.verdict || row.Scope != tc.scope || row.ID == "" || row.At == "" {
				t.Fatalf("row=%+v", row)
			}
			encoded, _ := json.Marshal(row)
			if strings.Contains(string(encoded), "/secret") {
				t.Fatalf("path leaked: %s", encoded)
			}
		})
	}
}

func TestUnknownGuardSessionUnattributed(t *testing.T) {
	st := testStore(t)

	a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(time.Millisecond)}})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/guard/decision", strings.NewReader(`{"agent":"claude","tool":"Read","path":"/secret","rule_id":"cloud-creds","session_id":"unknown"}`))
	a.handleGuardDecision(rec, req)
	var decision guard.Decision
	if err := json.Unmarshal(rec.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != "deny" {
		t.Fatalf("decision=%+v", decision)
	}
	rows := guardDecisionRows(t, st, "", 10)
	if len(rows) != 1 || rows[0].SessionID != "" {
		t.Fatalf("rows=%+v", rows)
	}
}

func TestDeduplicatedGuardRequestsPersistSeparately(t *testing.T) {
	st := testStore(t)
	now := time.Now()
	st.UpsertSession(model.Session{ID: "session-1", Harness: "claude", StartedAt: now, LastSeenAt: now})

	a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(2 * time.Second)}})
	type response struct {
		status int
		body   string
	}
	done := make(chan response, 2)
	for i := 0; i < 2; i++ {
		go func() {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/guard/decision", strings.NewReader(`{"agent":"claude","tool":"Read","path":"/secret","rule_id":"cloud-creds","session_id":"session-1"}`))
			a.handleGuardDecision(rec, req)
			done <- response{status: rec.Code, body: rec.Body.String()}
		}()
	}
	deadline := time.Now().Add(time.Second)
	for len(a.guardBroker.Pending()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	pending := a.guardBroker.Pending()
	if len(pending) != 1 {
		t.Fatalf("pending=%+v", pending)
	}
	// Give the second request time to join the first waiter's fan-out. One
	// that arrives later gets its own prompt, which is answered the same way.
	time.Sleep(20 * time.Millisecond)
	for answered, deadline := 0, time.After(10*time.Second); answered < 2; {
		for _, p := range a.guardBroker.Pending() {
			a.guardBroker.Resolve(p.ID, guard.Decision{Verdict: "deny", Scope: "once"})
		}
		select {
		case got := <-done:
			answered++
			if got.status != http.StatusOK {
				t.Fatalf("request %d returned HTTP %d: %s", answered, got.status, got.body)
			}
		case <-time.After(5 * time.Millisecond):
		case <-deadline:
			t.Fatalf("answered %d of 2 requests", answered)
		}
	}
	// The production write is best effort with a 100 ms bound; a host too
	// busy to meet it drops the row and says so in write health.
	if h := st.WriteHealth(); slices.Contains(h.Active, "guard decisions") {
		t.Skipf("guard decision write exceeded its production bound on this host: %+v", h)
	}
	rows := guardDecisionRows(t, st, "session-1", 10)
	if len(rows) != 2 || rows[0].ID == rows[1].ID {
		t.Fatalf("rows=%+v, want distinct persisted outcomes", rows)
	}
}

// guardDecisionAsync posts a prompt-mode decision request with ctx and
// returns once the prompt is pending.
func guardDecisionAsync(t *testing.T, a *API, ctx context.Context) (string, chan guard.Decision) {
	t.Helper()
	out := make(chan guard.Decision, 1)
	go func() {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/guard/decision", strings.NewReader(`{"agent":"claude","tool":"Read","path":"/secret","rule_id":"cloud-creds"}`)).WithContext(ctx)
		a.handleGuardDecision(rec, req)
		var d guard.Decision
		_ = json.Unmarshal(rec.Body.Bytes(), &d)
		out <- d
	}()
	deadline := time.Now().Add(time.Second)
	for len(a.guardBroker.Pending()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("prompt never became pending")
		}
		time.Sleep(time.Millisecond)
	}
	return a.guardBroker.Pending()[0].ID, out
}

// A hook that stops waiting withdraws its prompt: a later Allow Always
// resolves nothing, saves no rule, and the decision is recorded as a deny.
func TestGuardAnswerAfterTheHookLeftSavesNoRule(t *testing.T) {
	st := testStore(t)

	a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(time.Minute)}})
	ctx, cancel := context.WithCancel(context.Background())
	id, out := guardDecisionAsync(t, a, ctx)
	cancel()
	if d := <-out; d.Verdict != "deny" || d.Reason != "withdrawn" {
		t.Fatalf("decision = %+v, want deny/withdrawn", d)
	}
	if len(a.guardBroker.Pending()) != 0 {
		t.Fatalf("pending = %+v, want the prompt withdrawn", a.guardBroker.Pending())
	}
	rec := httptest.NewRecorder()
	a.handleGuardResolve(rec, httptest.NewRequest(http.MethodPost, "/guard/resolve", strings.NewReader(`{"id":"`+id+`","verdict":"allow","scope":"always"}`)))
	if !strings.Contains(rec.Body.String(), `"resolved":false`) {
		t.Fatalf("late resolve = %s, want resolved:false", rec.Body.String())
	}
	if _, ok := st.LookupGuardRule("claude", "cloud-creds"); ok {
		t.Fatal("late Allow Always saved a guard rule")
	}
	if rows := guardDecisionRows(t, st, "", 10); len(rows) != 1 || rows[0].Verdict != "deny" {
		t.Fatalf("recorded = %+v, want one deny", rows)
	}
}

// endedAtAnswer is a request context that has ended by the time the answer
// is read, but whose Done never fires: the hook leaves at the moment the
// answer lands.
type endedAtAnswer struct{ context.Context }

func (endedAtAnswer) Err() error { return context.Canceled }

// An Allow Always that lands as the hook leaves is not applied.
func TestGuardAnswerRacingTheHookLeavingSavesNoRule(t *testing.T) {
	st := testStore(t)

	a := newTestAPI(Deps{SocketPath: "", Store: st, Killer: &fakeKiller{}, Status: func() Status { return Status{Running: true} }, Guard: GuardDeps{Broker: guard.NewBroker(time.Minute)}})
	id, out := guardDecisionAsync(t, a, endedAtAnswer{context.Background()})
	if !a.guardBroker.Resolve(id, guard.Decision{Verdict: "allow", Scope: "always"}) {
		t.Fatal("resolve did not reach the request")
	}
	if d := <-out; d.Verdict != "deny" || d.Reason != "withdrawn" {
		t.Fatalf("decision = %+v, want deny/withdrawn", d)
	}
	if _, ok := st.LookupGuardRule("claude", "cloud-creds"); ok {
		t.Fatal("Allow Always for a hook that had left saved a guard rule")
	}
}

func TestGuardDecisionReturns503WhenServerShuttingDown(t *testing.T) {
	st := testStore(t)
	a := newTestAPI(Deps{
		SocketPath: "", Store: st, Killer: &fakeKiller{},
		Status: func() Status { return Status{Running: true} },
		Guard:  GuardDeps{Broker: guard.NewBroker(time.Minute)},
	})
	lifeCtx, stopServer := context.WithCancel(context.Background())
	a.life = lifeCtx

	reqCtx, cancelReq := context.WithCancel(context.Background())
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		req := httptest.NewRequest(http.MethodPost, "/guard/decision",
			strings.NewReader(`{"agent":"antigravity","tool":"Bash","path":"git push origin","rule_id":"untrusted-egress"}`)).WithContext(reqCtx)
		a.handleGuardDecision(rec, req)
	}()

	// Wait for the prompt to queue, then simulate server shutdown.
	deadline := time.Now().Add(2 * time.Second)
	for len(a.guardBroker.Pending()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("prompt never queued")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stopServer()
	cancelReq()
	<-done

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d (%s), want 503 during daemon shutdown", rec.Code, rec.Body.String())
	}
}

func TestGuardTimeoutAndQueueFullEmitResolvedEvent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		full   bool
		reason string
	}{
		{"timeout", false, "timeout"},
		{"queue-full", true, "queue-full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := testStore(t)
			timeout := 25 * time.Millisecond
			if tc.full {
				timeout = time.Second
			}
			var emitted []event.Event
			a := newTestAPI(Deps{
				SocketPath: "", Store: st, Killer: &fakeKiller{},
				Status: func() Status { return Status{Running: true} },
				Guard:  GuardDeps{Broker: guard.NewBroker(timeout)},
				Telemetry: TelemetryDeps{PublishEvent: func(e event.Event) {
					emitted = append(emitted, e)
				}},
			})
			if tc.full {
				for i := 0; i < guard.MaxWaiters; i++ {
					p := guard.Pending{ID: fmt.Sprintf("fill-%d", i), Agent: "grok-build", RuleID: "rule", Path: fmt.Sprintf("/p-%d", i)}
					go a.guardBroker.Request(context.Background(), p)
				}
				deadline := time.Now().Add(time.Second)
				for len(a.guardBroker.Pending()) < guard.MaxWaiters && time.Now().Before(deadline) {
					time.Sleep(time.Millisecond)
				}
			}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "/guard/decision",
				strings.NewReader(`{"agent":"grok-build","tool":"Read","path":"/x/.env","rule_id":"env-files"}`))
			a.handleGuardDecision(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			wantDetail := tc.reason + ":grok-build:Read:/x/.env"
			found := false
			for _, e := range emitted {
				if e.Kind == event.KindGuardResolved && e.Detail == wantDetail {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected KindGuardResolved detail %q, got %+v", wantDetail, emitted)
			}
		})
	}
}
