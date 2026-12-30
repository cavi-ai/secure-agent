package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/cavi-ai/secure-agent/daemon/internal/testutil"
	"path/filepath"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

func TestReviewSchemaIsAtomicAtTheCurrentVersion(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "reviews.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var version, tables int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != schemaVersion {
		t.Fatalf("review schema version = %d, %v; want %d", version, err, schemaVersion)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name IN ('finding_reviews','finding_review_members','finding_review_actions')`).Scan(&tables); err != nil || tables != 3 {
		t.Fatalf("review tables = %d, %v; want 3", tables, err)
	}
}

func TestReviewTransactionWaitsForConcurrentWriter(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("source")
	s.PutFlag(f)
	var seq int
	var name, path string
	if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	writer, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	writer.SetMaxOpenConns(1)
	if _, err = writer.Exec(`BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		_, err := writer.Exec(`COMMIT`)
		released <- err
	}()
	_, reviewErr := s.ObserveFindingReview(f, model.AssessFinding(f))
	if err = <-released; err != nil {
		t.Fatal(err)
	}
	if reviewErr != nil {
		t.Fatalf("review transaction failed to wait for the bounded writer: %v", reviewErr)
	}
	if h := s.WriteHealth(); len(h.Active) != 0 {
		t.Fatalf("transient writer degraded the review projection: %+v", h)
	}
}

func reviewStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "reviews.db"), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err = s.UpsertSession(model.Session{ID: "session", Harness: "codex", Confidence: model.ConfHook, StartedAt: time.Now(), LastSeenAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return s
}

func reviewFlag(id string) model.Flag {
	at := time.Date(2026, 10, 8, 21, 0, 0, 0, time.UTC)
	return model.Flag{ID: id, Rule: "sensitive-read-then-connect", Agent: "codex", PID: 42, SessionID: "session", Workspace: "/work", Severity: 3, TS: at,
		Evidence: []model.EvidenceItem{{Kind: "read", Label: "/work/credentials", Sub: "sensitive read", PID: 42, Exe: "agent", TS: at.Format(time.RFC3339Nano)}, {Kind: "connect", Label: "203.0.113.5:443", Sub: "egress", PID: 42, TS: at.Add(time.Second).Format(time.RFC3339Nano)}}}
}

func insertReviewFlag(t *testing.T, s *Store, f model.Flag) {
	t.Helper()
	ev, err := json.Marshal(f.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.db.Exec(`INSERT INTO flags (id,rule,severity,ts,pid,agent,session_id,workspace,evidence) VALUES (?,?,?,?,?,?,?,?,?)`,
		f.ID, f.Rule, f.Severity, f.TS.UTC().Format(time.RFC3339Nano), f.PID, f.Agent, f.SessionID, f.Workspace, string(ev))
	if err != nil {
		t.Fatal(err)
	}
}

func TestReviewReadHealthFailureMissingAndRecovery(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("source-health")
	if _, err := s.PutFlag(f); err != nil {
		t.Fatal(err)
	}
	r := onlyReview(t, s)
	if _, err := s.db.Exec("ALTER TABLE finding_review_members RENAME TO unavailable_members"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindingReviewID(f.ID); err == nil {
		t.Fatal("unavailable membership query reported success")
	}
	h := s.WriteHealth()
	if h.ReadFailures != 1 || len(h.ReadActive) != 1 || h.ReadActive[0] != "finding reviews" {
		t.Errorf("membership failure was not recorded: %+v", h)
	}
	if _, err := s.db.Exec("ALTER TABLE unavailable_members RENAME TO finding_review_members"); err != nil {
		t.Fatal(err)
	}
	if id, err := s.FindingReviewID(f.ID); err != nil || id != r.ID {
		t.Fatalf("membership recovery: %q %v", id, err)
	}
	if h := s.WriteHealth(); h.ReadFailures != 1 || len(h.ReadActive) != 0 {
		t.Errorf("membership recovery health: %+v", h)
	}
	if _, err := s.db.Exec("UPDATE finding_reviews SET record_json='invalid' WHERE id=?", r.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.GetFindingReview(r.ID); err == nil {
		t.Fatal("malformed record reported success")
	}
	if _, err := s.db.Exec("DELETE FROM finding_reviews WHERE id=?", r.ID); err != nil {
		t.Fatal(err)
	}
	if _, found, err := s.GetFindingReview(r.ID); err != nil || found {
		t.Fatalf("healthy missing row: found=%v err=%v", found, err)
	}
	if h := s.WriteHealth(); h.ReadFailures != 2 || len(h.ReadActive) != 0 {
		t.Errorf("healthy missing row did not clear stale warning: %+v", h)
	}
}

func onlyReview(t *testing.T, s *Store) model.ReviewRecord {
	t.Helper()
	p, err := s.ListFindingReviews("", 100)
	if err != nil || len(p.Reviews) != 1 {
		t.Fatalf("reviews=%+v err=%v", p, err)
	}
	return p.Reviews[0]
}

func TestReviewDecisionSurvivesReplayRepeatAndRestart(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("first")
	s.PutFlag(f)
	r := onlyReview(t, s)
	req := model.ReviewDecisionRequest{ID: r.ID, Revision: r.Revision, Action: "acknowledge"}
	first, err := s.DecideFindingReview(req)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.DecideFindingReview(req)
	if err != nil || !first.At.Equal(again.At) {
		t.Fatalf("duplicate receipt=%+v %v", again, err)
	}
	f.ID = "second"
	s.PutFlag(f)
	s.PutFlag(f)
	s.BumpFlagRepeat("second", f.TS.Add(time.Minute))
	r = onlyReview(t, s)
	if r.Count != 3 || r.ReviewState != "reviewed" || r.Revision != 1 || r.Assessment.Risk != "high" {
		t.Fatalf("identical activity recreated review or erased risk: %+v", r)
	}
	var actions int
	s.db.QueryRow(`SELECT COUNT(*) FROM finding_review_actions`).Scan(&actions)
	if actions != 1 {
		t.Fatalf("repeat appended actions: %d", actions)
	}
	var seq int
	var name, path string
	if err = s.db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &path); err != nil {
		t.Fatal(err)
	}
	s.Close()
	reopened, err := Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	r = onlyReview(t, reopened)
	if r.ReviewState != "reviewed" || r.Count != 3 {
		t.Fatalf("backfill reset decision: %+v", r)
	}
}

func TestReviewStrongerLateEvidenceReopensAndRejectsStaleDecision(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("first")
	s.PutFlag(f)
	old := onlyReview(t, s)
	s.DecideFindingReview(model.ReviewDecisionRequest{ID: old.ID, Revision: old.Revision, Action: "acknowledge"})
	f.ID = "stronger"
	f.TS = f.TS.Add(-time.Minute)
	f.Evidence[0].Sub = "agent tool read"
	s.PutFlag(f)
	r := onlyReview(t, s)
	if r.Revision != 2 || r.ReviewState != "unreviewed" || r.Assessment.Risk != "critical" {
		t.Fatalf("stronger late evidence inherited decision: %+v", r)
	}
	if r.EvidenceFlagID != "stronger" || !r.EvidenceFlagAvailable {
		t.Fatalf("critical review links weaker evidence: %+v", r)
	}
	_, err := s.DecideFindingReview(model.ReviewDecisionRequest{ID: r.ID, Revision: old.Revision, Action: "acknowledge"})
	if !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("stale decision=%v", err)
	}
	f.ID = "weaker-late"
	f.Evidence[0].Sub = "sensitive read"
	f.TS = f.TS.Add(-time.Hour)
	s.PutFlag(f)
	r = onlyReview(t, s)
	if r.Revision != 2 || r.Assessment.Risk != "critical" || r.EvidenceFlagID != "stronger" {
		t.Fatalf("late weaker evidence downgraded review: %+v", r)
	}
}

func TestReviewEqualRankKnownRiskReplacesUnknownEvidenceFlag(t *testing.T) {
	s := reviewStore(t)
	stored := reviewFlag("stored-unknown")
	insertReviewFlag(t, s, stored)
	unknown := model.FindingAssessment{DetectorSeverity: stored.Severity, Risk: "unknown", Control: "unknown", ResidualRisk: "unknown"}
	if _, err := s.ObserveFindingReview(stored, unknown); err != nil {
		t.Fatal(err)
	}
	r := onlyReview(t, s)
	if r.Assessment.Risk != "unknown" || r.EvidenceFlagID != stored.ID {
		t.Fatalf("unknown evidence: %+v", r)
	}
	known := reviewFlag("known-risk")
	known.TS = known.TS.Add(time.Minute)
	if _, err := s.PutFlag(known); err != nil {
		t.Fatal(err)
	}
	r = onlyReview(t, s)
	if r.Assessment.Risk != "high" || r.EvidenceFlagID != known.ID {
		t.Fatalf("equal-rank known risk kept unknown evidence: %+v", r)
	}
}

func TestReviewControlOnlyChangeKeepsEvidenceFlag(t *testing.T) {
	s := reviewStore(t)
	stored := reviewFlag("stored-evidence")
	if _, err := s.PutFlag(stored); err != nil {
		t.Fatal(err)
	}
	later := reviewFlag("control-only")
	later.TS = later.TS.Add(time.Minute)
	insertReviewFlag(t, s, later)
	a := model.AssessFinding(later)
	a.Control = "blocked"
	if _, err := s.ObserveFindingReview(later, a); err != nil {
		t.Fatal(err)
	}
	r := onlyReview(t, s)
	if r.Assessment.Risk != "high" || r.Assessment.Control != "blocked" || r.EvidenceFlagID != stored.ID || r.LatestFlagID != later.ID {
		t.Fatalf("control change replaced evidence: %+v", r)
	}
}

func TestReviewContextSeparatesDestinationsSessionsAndUnknownIdentity(t *testing.T) {
	for _, variant := range []string{"destination", "port", "resource", "session", "unknown"} {
		t.Run(variant, func(t *testing.T) {
			s := reviewStore(t)
			f := reviewFlag("first")
			if variant == "unknown" {
				f.SessionID = ""
			}
			s.PutFlag(f)
			f.ID = "second"
			switch variant {
			case "destination":
				f.Evidence[1].Label = "203.0.113.6:443"
			case "port":
				f.Evidence[1].Label = "203.0.113.5:8443"
			case "resource":
				f.Evidence[0].Label = "/work/other"
			case "session":
				f.SessionID = "other"
				s.UpsertSession(model.Session{ID: "other", Confidence: model.ConfHook})
			}
			s.PutFlag(f)
			p, err := s.ListFindingReviews("", 100)
			if err != nil || len(p.Reviews) != 2 {
				t.Fatalf("contexts merged: %+v %v", p, err)
			}
		})
	}
}

func TestReviewSourceExpiryDoesNotResolveRisk(t *testing.T) {
	s := reviewStore(t)
	s.PutFlag(reviewFlag("source"))
	r := onlyReview(t, s)
	s.db.Exec(`DELETE FROM flags WHERE id='source'`)
	r, ok, err := s.GetFindingReview(r.ID)
	if err != nil || !ok || r.EvidenceAvailable || r.EvidenceFlagAvailable || r.ReviewState != "unreviewed" || r.Assessment.Risk != "high" {
		t.Fatalf("expiry fabricated safety: %+v %v", r, err)
	}
	_, err = s.DecideFindingReview(model.ReviewDecisionRequest{ID: r.ID, Revision: r.Revision, Action: "acknowledge"})
	if !errors.Is(err, ErrReviewMissing) {
		t.Fatalf("decision on unavailable evidence=%v", err)
	}
}

func TestReviewWriteFailureRetainsSourceAndDecisionIsAtomic(t *testing.T) {
	s := reviewStore(t)
	s.PutFlag(reviewFlag("source"))
	r := onlyReview(t, s)
	s.db.Exec(`CREATE TRIGGER fail_receipt BEFORE INSERT ON finding_review_actions BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	_, err := s.DecideFindingReview(model.ReviewDecisionRequest{ID: r.ID, Revision: r.Revision, Action: "acknowledge"})
	if err == nil {
		t.Fatal("receipt failure accepted")
	}
	f, ok := testutil.Lookup[model.Flag](t)(s.GetFlag("source"))
	if !ok || f.Acknowledged {
		t.Fatalf("partial acknowledgment: %+v", f)
	}
	r = onlyReview(t, s)
	if r.ReviewState != "unreviewed" {
		t.Fatalf("partial decision: %+v", r)
	}
	s.db.Exec(`CREATE TRIGGER fail_review BEFORE INSERT ON finding_reviews BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	result, err := s.PutFlag(reviewFlag("second"))
	if err != nil || !result.Changed {
		t.Fatalf("projection lost detection: %+v %v", result, err)
	}
	if _, ok = testutil.Lookup[model.Flag](t)(s.GetFlag("second")); !ok {
		t.Fatal("source lost")
	}
	p, err := s.ListFindingReviews("", 100)
	if err != nil || !p.Degraded {
		t.Fatalf("projection failure hidden: %+v %v", p, err)
	}
}

func TestReviewCapacityRetainsUnresolvedSources(t *testing.T) {
	s := reviewStore(t)
	for i := 0; i < maxFindingReviews; i++ {
		if _, err := s.db.Exec(`INSERT INTO finding_reviews VALUES (?,?,?,'{}','unreviewed','',NULL)`, fmt.Sprint(i), fmt.Sprint(i), ""); err != nil {
			t.Fatal(err)
		}
	}
	res, err := s.PutFlag(reviewFlag("at-cap"))
	if err != nil || !res.Changed {
		t.Fatalf("cap lost flag: %+v %v", res, err)
	}
	if h := s.WriteHealth(); len(h.Active) == 0 {
		t.Fatalf("capacity failure hidden: %+v", h)
	}
	var total int
	s.db.QueryRow(`SELECT COUNT(*) FROM finding_reviews`).Scan(&total)
	if total != maxFindingReviews {
		t.Fatalf("cap evicted unresolved metadata: %d", total)
	}
}

func TestReviewSessionPromotionPreservesIdentityAndReopensRevision(t *testing.T) {
	s := reviewStore(t)
	s.PutFlag(reviewFlag("source"))
	old := onlyReview(t, s)
	s.DecideFindingReview(model.ReviewDecisionRequest{ID: old.ID, Revision: old.Revision, Action: "acknowledge"})
	if err := s.RekeySession("session", "canonical"); err != nil {
		t.Fatal(err)
	}
	r := onlyReview(t, s)
	if r.ID != old.ID || r.Context.SessionID != "canonical" || r.Revision != 2 || r.ReviewState != "unreviewed" {
		t.Fatalf("promotion lost or reused review: %+v", r)
	}
	f := reviewFlag("next")
	f.SessionID = "canonical"
	s.PutFlag(f)
	r = onlyReview(t, s)
	if r.Count != 2 {
		t.Fatalf("promotion lost continuity: %+v", r)
	}
}

// A flag keeps its review across restarts when its session row later changes
// reliability, either way.
func TestReviewKeepsAttributionWhenSessionChanges(t *testing.T) {
	for _, tc := range []struct {
		name, attribution string
		session           model.Session
		change            func(t *testing.T, s *Store)
	}{
		{"retention pruned the session", "stored-session",
			model.Session{ID: "session", Harness: "codex", Confidence: model.ConfHook, StartedAt: time.Now(), LastSeenAt: time.Now()},
			func(t *testing.T, s *Store) {
				if err := s.EndSession("session", time.Now().Add(-31*24*time.Hour)); err != nil {
					t.Fatal(err)
				}
				s.retain()
				if _, ok, err := s.GetSession("session"); ok || err != nil {
					t.Fatalf("retention kept the ended session: ok=%v err=%v", ok, err)
				}
			}},
		{"session gained its root start time", "source-only",
			model.Session{ID: "session", Harness: "codex", Confidence: model.ConfProcessTree, RootPID: 42, StartedAt: time.Now(), LastSeenAt: time.Now()},
			func(t *testing.T, s *Store) {
				if err := s.UpsertSession(model.Session{ID: "session", Harness: "codex", Confidence: model.ConfProcessTree, RootPID: 42, RootStartedAt: "1700000000", StartedAt: time.Now(), LastSeenAt: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "reviews.db")
			s, err := Open(path, "")
			if err != nil {
				t.Fatal(err)
			}
			if err = s.UpsertSession(tc.session); err != nil {
				t.Fatal(err)
			}
			s.PutFlag(reviewFlag("source"))
			old := onlyReview(t, s)
			if _, err = s.DecideFindingReview(model.ReviewDecisionRequest{ID: old.ID, Revision: old.Revision, Action: "acknowledge"}); err != nil {
				t.Fatal(err)
			}
			tc.change(t, s)
			s.Close()
			reopened, err := Open(path, "")
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if h := reopened.WriteHealth(); len(h.Active) != 0 || h.Failures != 0 {
				t.Fatalf("review backfill failed: %+v", h)
			}
			r := onlyReview(t, reopened)
			if r.ID != old.ID || r.Context.Attribution != tc.attribution || r.ReviewState != "reviewed" || r.Count != 1 {
				t.Fatalf("review changed: %+v", r)
			}
		})
	}
}

func TestReviewSourceWriteWithoutProjectionRejectsOldRevision(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("source")
	s.PutFlag(f)
	r := onlyReview(t, s)
	s.db.Exec(`CREATE TRIGGER fail_review BEFORE INSERT ON finding_reviews BEGIN SELECT RAISE(ABORT,'fixture'); END`)
	f.Evidence[0].Sub = "agent tool read"
	if _, err := s.PutFlag(f); err != nil {
		t.Fatal(err)
	}
	if id, err := s.FindingReviewID(f.ID); err != nil || id != "" {
		t.Fatalf("stale projection covers changed source: %q %v", id, err)
	}
	_, err := s.DecideFindingReview(model.ReviewDecisionRequest{ID: r.ID, Revision: r.Revision, Action: "acknowledge"})
	if !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("changed source accepted old receipt: %v", err)
	}
}

func TestReviewFlagAcknowledgmentPersistsAndDoesNotChangeRisk(t *testing.T) {
	s := reviewStore(t)
	s.PutFlag(reviewFlag("source"))
	if !s.AcknowledgeFlag("source") {
		t.Fatal("flag acknowledgment failed")
	}
	r := onlyReview(t, s)
	if r.ReviewState != "reviewed" || r.Assessment.Risk != "high" || r.Decision == nil || r.Decision.Source != "source-flag-state" {
		t.Fatalf("acknowledged state lost: %+v", r)
	}
	s.PutFlag(reviewFlag("identical"))
	r = onlyReview(t, s)
	if r.ReviewState != "reviewed" || r.Count != 2 {
		t.Fatalf("acknowledged review recreated chore: %+v", r)
	}
}

func TestReviewPromotionCollisionKeepsSeparateReceipts(t *testing.T) {
	s := reviewStore(t)
	s.UpsertSession(model.Session{ID: "canonical", Confidence: model.ConfHook})
	f := reviewFlag("old")
	s.PutFlag(f)
	f.ID = "canonical-source"
	f.SessionID = "canonical"
	s.PutFlag(f)
	if err := s.RekeySession("session", "canonical"); err != nil {
		t.Fatal(err)
	}
	p, err := s.ListFindingReviews("", 100)
	if err != nil || len(p.Reviews) != 2 {
		t.Fatalf("promotion merged contexts: %+v %v", p, err)
	}
	f.ID = "old"
	f.Repeats = 1
	s.PutFlag(f)
	if h := s.WriteHealth(); len(h.Active) > 0 {
		t.Fatalf("isolated source update failed: %+v", h)
	}
}

// The startup backfill reads each page of 100 flags in two statements and
// observes it in one transaction, not one read and one transaction per flag.
func TestReviewBackfillObservesEachPageInOneTransaction(t *testing.T) {
	s := reviewStore(t)
	for i := range 250 {
		insertReviewFlag(t, s, reviewFlag(fmt.Sprintf("source-%03d", i)))
	}
	var txs int
	s.reviewTxBegun = func() { txs++ }
	if err := s.backfillFindingReviews(); err != nil {
		t.Fatal(err)
	}
	if txs != 3 {
		t.Fatalf("backfill used %d review transactions for 250 flags, want 3", txs)
	}
	var members int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM finding_review_members`).Scan(&members); err != nil || members != 250 {
		t.Fatalf("observed members = %d, %v; want all 250 flags", members, err)
	}
	if r := onlyReview(t, s); r.Count != 250 || r.FirstSeen.IsZero() {
		t.Fatalf("review = %+v, want one review counting every flag", r)
	}
}

func TestReviewBackfillPreservesReportedClosure(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("source")
	s.PutFlag(f)
	if _, err := s.db.Exec(`INSERT INTO incidents(id,flag_id,rule,session_id,status,resolved_at,report_json) VALUES ('incident','source','sensitive-read-then-connect','session','resolved','2026-10-08T22:00:00Z','{}')`); err != nil {
		t.Fatal(err)
	}
	if err := s.backfillFindingReviews(); err != nil {
		t.Fatal(err)
	}
	r := onlyReview(t, s)
	if r.ReviewState != "closed_reported" || r.Assessment.Risk != "high" || r.Decision == nil || r.Decision.Source != "incident-status" {
		t.Fatalf("reported closure lost or treated as remediation: %+v", r)
	}
}

func TestPutFlagPreservesLinkedReviewSessionID(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("linked")
	if _, err := s.PutFlag(f); err != nil {
		t.Fatal(err)
	}
	f.SessionID = "other-session"
	if _, err := s.PutFlag(f); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.GetFlag("linked")
	if err != nil || !found {
		t.Fatalf("GetFlag(linked): found=%v err=%v", found, err)
	}
	if got.SessionID != "session" {
		t.Fatalf("PutFlag overwrote linked review session_id: got %q, want %q", got.SessionID, "session")
	}
	// Updating a non-session column still preserves the linked session_id.
	f.Severity = 3
	if _, err := s.PutFlag(f); err != nil {
		t.Fatal(err)
	}
	got, found, err = s.GetFlag("linked")
	if err != nil || !found || got.SessionID != "session" || got.Severity != 3 {
		t.Fatalf("GetFlag(linked) after severity update = %+v found=%v err=%v", got, found, err)
	}
	if h := s.WriteHealth(); len(h.Active) > 0 || h.Failures != 0 {
		t.Fatalf("unexpected write health error: %+v", h)
	}
}

func TestPutFlagPreservesPersistedAcknowledgementOnRewrite(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		t.Run(fmt.Sprint(acknowledged), func(t *testing.T) {
			s := reviewStore(t)
			f := reviewFlag("source")
			f.Acknowledged = acknowledged
			if _, err := s.PutFlag(f); err != nil {
				t.Fatal(err)
			}
			f.Acknowledged = !acknowledged
			f.Severity--
			if result, err := s.PutFlag(f); err != nil || !result.Changed {
				t.Fatalf("rewrite = %+v, %v", result, err)
			}
			stored, found, err := s.GetFlag(f.ID)
			if err != nil || !found || stored.Acknowledged != acknowledged {
				t.Fatalf("stored acknowledgement = %v, found=%v, err=%v, want %v", stored.Acknowledged, found, err, acknowledged)
			}
		})
	}
}

func TestReviewBackfillHealsUnreviewedSameProcessDrift(t *testing.T) {
	s := reviewStore(t)
	started := "2026-12-17T00:27:44.683471Z"
	if err := s.UpsertSession(model.Session{ID: "proc-old", Harness: "openclaw", RootPID: 42, RootStartedAt: started, Confidence: model.ConfProcessTree}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertSession(model.Session{ID: "canon-new", Harness: "openclaw", RootPID: 42, RootStartedAt: started, Confidence: model.ConfTranscript}); err != nil {
		t.Fatal(err)
	}
	drifted := reviewFlag("drifted")
	drifted.SessionID = "proc-old"
	drifted.Severity = 4
	drifted.TS = drifted.TS.Add(time.Minute)
	drifted.Evidence[0].Sub = "agent tool read"
	if _, err := s.PutFlag(drifted); err != nil {
		t.Fatal(err)
	}
	sibling := reviewFlag("sibling")
	sibling.SessionID = "proc-old"
	if _, err := s.PutFlag(sibling); err != nil {
		t.Fatal(err)
	}
	oldReviewID, err := s.FindingReviewID("drifted")
	if err != nil {
		t.Fatal(err)
	}
	before, ok, err := s.GetFindingReview(oldReviewID)
	if err != nil || !ok || before.EvidenceFlagID != drifted.ID || before.LatestFlagID != drifted.ID {
		t.Fatalf("review before drift = %+v, found=%v, err=%v", before, ok, err)
	}
	// Simulate a PutFlag overwrite that changed flags.session_id without RekeySession.
	if _, err := s.db.Exec(`UPDATE flags SET session_id='canon-new' WHERE id='drifted'`); err != nil {
		t.Fatal(err)
	}
	if err := s.backfillFindingReviews(); err != nil {
		t.Fatalf("backfillFindingReviews() = %v, want nil", err)
	}
	if h := s.WriteHealth(); h.Failures != 0 || len(h.Active) > 0 {
		t.Fatalf("unexpected write health after heal: %+v", h)
	}
	newReviewID, err := s.FindingReviewID("drifted")
	if err != nil || newReviewID == "" || newReviewID == oldReviewID {
		t.Fatalf("healed review link = %q (old=%q) err=%v", newReviewID, oldReviewID, err)
	}
	oldRev, ok, err := s.GetFindingReview(oldReviewID)
	if err != nil || !ok || oldRev.Count != 1 {
		t.Fatalf("sibling review after heal = %+v ok=%v err=%v, want count=1", oldRev, ok, err)
	}
	if oldRev.EvidenceFlagID != sibling.ID || oldRev.LatestFlagID != sibling.ID || oldRev.Severity != sibling.Severity ||
		oldRev.Assessment.Risk != "high" || !oldRev.FirstSeen.Equal(sibling.TS) || !oldRev.LastSeen.Equal(sibling.TS) || oldRev.Revision <= before.Revision {
		t.Fatalf("sibling review retained moved evidence: %+v", oldRev)
	}
	newRev, ok, err := s.GetFindingReview(newReviewID)
	if err != nil || !ok || newRev.Context.SessionID != "canon-new" || newRev.Count != 1 {
		t.Fatalf("healed review = %+v ok=%v err=%v", newRev, ok, err)
	}
}

func TestReviewBackfillRejectsUnknownOrDifferentRootIdentity(t *testing.T) {
	for _, tc := range []struct {
		name        string
		oldPID, pid int32
		started     string
	}{
		{"different PID", 42, 43, "2026-12-17T00:00:00Z"},
		{"missing PIDs", 0, 0, "2026-12-17T00:00:00Z"},
		{"zero start", 42, 42, "0001-01-01T00:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := reviewStore(t)
			for _, sess := range []model.Session{
				{ID: "prior", Harness: "codex", RootPID: tc.oldPID, RootStartedAt: tc.started, Confidence: model.ConfProcessTree},
				{ID: "target", Harness: "codex", RootPID: tc.pid, RootStartedAt: tc.started, Confidence: model.ConfTranscript},
			} {
				if err := s.UpsertSession(sess); err != nil {
					t.Fatal(err)
				}
			}
			f := reviewFlag("drifted")
			f.SessionID = "prior"
			if _, err := s.PutFlag(f); err != nil {
				t.Fatal(err)
			}
			id, err := s.FindingReviewID(f.ID)
			if err != nil || id == "" {
				t.Fatalf("initial review = %q, %v", id, err)
			}
			if _, err := s.db.Exec(`UPDATE flags SET session_id='target' WHERE id=?`, f.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.backfillFindingReviews(); !errors.Is(err, ErrReviewConflict) {
				t.Fatalf("backfill = %v, want review conflict", err)
			}
			var storedID string
			if err := s.db.QueryRow(`SELECT review_id FROM finding_review_members WHERE flag_id=?`, f.ID).Scan(&storedID); err != nil || storedID != id {
				t.Fatalf("membership = %q, %v, want %q", storedID, err, id)
			}
		})
	}
}

func TestReviewBackfillIsolatesDestinationDecision(t *testing.T) {
	s := reviewStore(t)
	for _, sess := range []model.Session{
		{ID: "prior", Harness: "codex", RootPID: 42, RootStartedAt: "2026-12-17T00:00:00Z", Confidence: model.ConfProcessTree},
		{ID: "target", Harness: "codex", RootPID: 42, RootStartedAt: "2026-12-17T00:00:00Z", Confidence: model.ConfTranscript},
	} {
		if err := s.UpsertSession(sess); err != nil {
			t.Fatal(err)
		}
	}
	drifted, destination := reviewFlag("drifted"), reviewFlag("destination")
	drifted.SessionID, destination.SessionID = "prior", "target"
	for _, f := range []model.Flag{drifted, destination} {
		if _, err := s.PutFlag(f); err != nil {
			t.Fatal(err)
		}
	}
	destID, err := s.FindingReviewID(destination.ID)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := s.DecideFindingReview(model.ReviewDecisionRequest{ID: destID, Revision: 1, Action: "acknowledge"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE flags SET session_id='target' WHERE id=?`, drifted.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.backfillFindingReviews(); err != nil {
			t.Fatal(err)
		}
	}
	f, found, err := s.GetFlag(drifted.ID)
	if err != nil || !found || f.Acknowledged {
		t.Fatalf("repaired flag acknowledged=%v, found=%v, err=%v", f.Acknowledged, found, err)
	}
	id, err := s.FindingReviewID(drifted.ID)
	if err != nil || id == destID || id == "" {
		t.Fatalf("repaired review = %q, %v, destination = %q", id, err, destID)
	}
	r, found, err := s.GetFindingReview(id)
	if err != nil || !found || r.ReviewState != "unreviewed" || r.Decision != nil || r.Context.SessionID != "target" || r.Count != 1 {
		t.Fatalf("repaired review = %+v, found=%v, err=%v", r, found, err)
	}
	r, found, err = s.GetFindingReview(destID)
	if err != nil || !found || r.ReviewState != "reviewed" || r.Decision == nil || !r.Decision.At.Equal(receipt.At) || r.Count != 1 {
		t.Fatalf("destination review = %+v, found=%v, err=%v", r, found, err)
	}
}

func TestReviewBackfillReportsReceiptWriteFailure(t *testing.T) {
	s := reviewStore(t)
	f := reviewFlag("source")
	insertReviewFlag(t, s, f)
	if _, err := s.db.Exec(`UPDATE flags SET acknowledged=? WHERE id=?`, f.TS.Format(time.RFC3339Nano), f.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`CREATE TRIGGER reject_review_receipt BEFORE UPDATE ON finding_reviews
		WHEN json_extract(NEW.record_json, '$.decision.action') = 'acknowledge'
		BEGIN SELECT RAISE(ABORT, 'review receipt write failed'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.backfillFindingReviews(); err == nil {
		t.Fatal("backfill reported success after the receipt write failed")
	}
	if h := s.WriteHealth(); h.Failures != 1 || len(h.Active) != 1 || h.Active[0] != "finding reviews" {
		t.Fatalf("receipt write failure missing from health: %+v", h)
	}
	if _, err := s.db.Exec(`DROP TRIGGER reject_review_receipt`); err != nil {
		t.Fatal(err)
	}
	if err := s.backfillFindingReviews(); err != nil {
		t.Fatal(err)
	}
	if h := s.WriteHealth(); len(h.Active) != 0 {
		t.Fatalf("successful backfill did not clear the fault: %+v", h)
	}
}

func TestReviewBackfillRejectsDecidedOrDifferentProcessDriftAndContinues(t *testing.T) {
	s := reviewStore(t)
	if err := s.UpsertSession(model.Session{ID: "proc-a", Harness: "openclaw", RootStartedAt: "2026-12-17T00:00:00Z", Confidence: model.ConfProcessTree}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertSession(model.Session{ID: "proc-b", Harness: "openclaw", RootStartedAt: "2026-12-17T00:00:00Z", Confidence: model.ConfTranscript}); err != nil {
		t.Fatal(err)
	}
	decided := reviewFlag("decided")
	decided.SessionID = "proc-a"
	if _, err := s.PutFlag(decided); err != nil {
		t.Fatal(err)
	}
	decidedID, err := s.FindingReviewID("decided")
	if err != nil {
		t.Fatal(err)
	}
	decidedRev, _, err := s.GetFindingReview(decidedID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DecideFindingReview(model.ReviewDecisionRequest{ID: decidedID, Revision: decidedRev.Revision, Action: "acknowledge"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE flags SET session_id='proc-b' WHERE id='decided'`); err != nil {
		t.Fatal(err)
	}
	// Insert unbackfilled valid flags in both the first page and a second page.
	for i := range 105 {
		vf := reviewFlag(fmt.Sprintf("valid-%03d", i))
		vf.SessionID = "proc-b"
		vf.Evidence[1].Label = fmt.Sprintf("203.0.113.%d:443", (i%200)+1)
		insertReviewFlag(t, s, vf)
	}
	err = s.backfillFindingReviews()
	if !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("backfillFindingReviews() = %v, want ErrReviewConflict", err)
	}
	if h := s.WriteHealth(); h.Failures != 1 || len(h.Active) != 1 || h.Active[0] != "finding reviews" {
		t.Fatalf("WriteHealth() = %+v, want exactly 1 failure on finding reviews", h)
	}
	// Decided review must remain untouched.
	var storedReviewID string
	if err := s.db.QueryRow(`SELECT review_id FROM finding_review_members WHERE flag_id='decided'`).Scan(&storedReviewID); err != nil || storedReviewID != decidedID {
		t.Fatalf("decided member moved: %q err=%v", storedReviewID, err)
	}
	// Valid flags across both pages must still be backfilled.
	for _, id := range []string{"valid-000", "valid-104"} {
		if rid, err := s.FindingReviewID(id); err != nil || rid == "" {
			t.Fatalf("valid flag %s was not backfilled: rid=%q err=%v", id, rid, err)
		}
	}
}
