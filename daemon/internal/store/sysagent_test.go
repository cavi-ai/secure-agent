package store

import (
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

func TestClaimSysAgentActionIsDurableAndOneTime(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	user := s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "user", Content: "do it"})
	action := s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "assistant",
		LocalCommand: &model.SysAgentLocalCommand{Command: "true", Mode: "headless", Workdir: "/tmp"}})
	if s.ClaimSysAgentAction(user) || !s.ClaimSysAgentAction(action) || s.ClaimSysAgentAction(action) {
		t.Fatal("only an unclaimed assistant command can be claimed once")
	}
	if got, ok := s.GetSysAgentMessage(action); !ok || got.LocalRunID != -1 {
		t.Fatalf("claim marker was not durable: %+v", got)
	}
}

func TestMessageUpdateCannotUndoActionClaim(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "assistant", Origin: "analysis", ReviewState: "pending",
		LocalCommand: &model.SysAgentLocalCommand{Command: "true", Mode: "headless", Workdir: "/tmp"}})
	stale, _ := s.GetSysAgentMessage(id)
	if !s.ClaimSysAgentAction(id) || !s.SetSysAgentRecommendationState(id, "approved") {
		t.Fatal("claim failed")
	}
	stale.PlanID = 7
	s.PutSysAgentMessage(stale)
	got, _ := s.GetSysAgentMessage(id)
	if got.LocalRunID != -1 || got.ReviewState != "approved" || s.ClaimSysAgentAction(id) {
		t.Fatal("stale plan linkage reopened a consumed action")
	}
}

func TestAnalysisRecommendationQueueSurvivesChatClear(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	s.PutSysAgentMessage(model.SysAgentMessage{TS: now, Role: "user", Content: "ordinary"})
	s.PutSysAgentMessage(model.SysAgentMessage{TS: now, Role: "user", Origin: "analysis", Content: "telemetry"})
	id := s.PutSysAgentMessage(model.SysAgentMessage{TS: now, Role: "assistant", Origin: "analysis", ReviewState: "pending", FlagIDs: []string{"flag-a"}, Content: "Inspect flag-a"})
	if got := s.SysAgentRecommendations(10); len(got) != 1 || got[0].ID != id || got[0].FlagIDs[0] != "flag-a" {
		t.Fatalf("queue = %+v", got)
	}
	if s.SetSysAgentRecommendationState(id, "bogus") || s.SetSysAgentRecommendationState(id-1, "dismissed") {
		t.Fatal("only a pending analysis reply can be reviewed")
	}
	s.ClearSysAgentMessages()
	if got := s.SysAgentMessages(10); len(got) != 1 || got[0].ID != id {
		t.Fatalf("chat clear lost queue or kept chat: %+v", got)
	}
	if !s.SetSysAgentRecommendationState(id, "saved") || s.SetSysAgentRecommendationState(id, "dismissed") {
		t.Fatal("review must be one-time")
	}
	if got, ok := s.GetSysAgentMessage(id); !ok || got.ReviewState != "saved" {
		t.Fatalf("review state = %+v", got)
	}
}

func TestPendingRecommendationSurvivesChatRetention(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	old := s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "assistant", Origin: "analysis", ReviewState: "pending", Content: "review me"})
	for i := 0; i < maxSysAgentMessages+10; i++ {
		s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "user", Content: "ordinary chat"})
	}
	var retained int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM sysagent_messages`).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if retained != maxSysAgentMessages+1 {
		t.Fatalf("retained %d messages, want bounded chat plus pending recommendation", retained)
	}
	if s.PendingSysAgentRecommendations() != 1 {
		t.Fatal("pending recommendation was lost")
	}
	if got := s.SysAgentRecommendations(1); len(got) != 1 || got[0].ID != old {
		t.Fatalf("queue = %+v", got)
	}
}

func TestSysAgentMessagesPlansRuns(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()

	u := s.PutSysAgentMessage(model.SysAgentMessage{TS: now, Role: "user", Content: "set up signing"})
	a := s.PutSysAgentMessage(model.SysAgentMessage{TS: now, Role: "assistant", Content: "ok",
		LocalCommand: &model.SysAgentLocalCommand{Command: "git config commit.gpgsign true", Workdir: "/tmp", Mode: "terminal"}})
	if u == 0 || a <= u {
		t.Fatalf("ids = %d, %d", u, a)
	}
	msgs := s.SysAgentMessages(10)
	if len(msgs) != 2 || msgs[0].ID != u || msgs[1].LocalCommand == nil || msgs[1].LocalCommand.Command != "git config commit.gpgsign true" {
		t.Fatalf("messages not in chat order with their command: %+v", msgs)
	}

	p := model.SysAgentPlan{CreatedAt: now, Source: "agent", MessageID: a, Title: "Sign commits", Harness: "codex",
		Mode: "terminal", Task: "t", Status: "saved", Ready: true, Reason: "computed"}
	pid := s.PutSysAgentPlan(p)
	got, ok := s.GetSysAgentPlan(pid)
	if !ok || got.ID != pid || got.Title != "Sign commits" || got.Ready || got.Reason != "" {
		t.Fatalf("plan = %+v, %v; ready and reason must not be stored", got, ok)
	}
	m, _ := s.GetSysAgentMessage(a)
	m.PlanID = pid
	s.PutSysAgentMessage(m)
	if m, _ = s.GetSysAgentMessage(a); m.PlanID != pid || m.LocalCommand == nil {
		t.Fatalf("message update lost fields: %+v", m)
	}

	got.Status, got.RunID = "running", 7
	s.PutSysAgentPlan(got)
	if plans := s.SysAgentPlans(10); len(plans) != 1 || plans[0].Status != "running" || plans[0].RunID != 7 {
		t.Fatalf("plans after update = %+v", plans)
	}

	r1 := s.PutSysAgentRun(model.SysAgentRun{PlanID: pid, TS: now, Harness: "codex", Status: "running"})
	fin := now.Add(time.Minute)
	s.PutSysAgentRun(model.SysAgentRun{ID: r1, PlanID: pid, TS: now, FinishedAt: &fin, Harness: "codex", Status: "done"})
	r2 := s.PutSysAgentRun(model.SysAgentRun{PlanID: pid, TS: now, Harness: "codex", Status: "opened"})
	runs := s.SysAgentRuns(10)
	if len(runs) != 2 || runs[0].ID != r2 || runs[1].Status != "done" || runs[1].FinishedAt == nil {
		t.Fatalf("runs = %+v, want newest first with the finished update", runs)
	}

	s.ClearSysAgentMessages()
	if len(s.SysAgentMessages(10)) != 0 || len(s.SysAgentPlans(10)) != 1 {
		t.Fatal("clearing the chat must keep plans")
	}
	if !s.DeleteSysAgentPlan(pid) || s.DeleteSysAgentPlan(pid) {
		t.Fatal("delete must report whether a plan was there")
	}
}

func TestClaimSysAgentActionRejectsReviewedRecommendation(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, state := range []string{"saved", "dismissed", "approved"} {
		id := s.PutSysAgentMessage(model.SysAgentMessage{TS: time.Now(), Role: "assistant", Origin: "analysis", ReviewState: state,
			LocalCommand: &model.SysAgentLocalCommand{Command: "true", Mode: "headless", Workdir: "/tmp"}})
		if s.ClaimSysAgentAction(id) {
			t.Errorf("claimed %s recommendation", state)
		}
	}
}

func TestSysAgentUpdateReportsStorageFailure(t *testing.T) {
	s, err := Open("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := s.PutSysAgentPlan(model.SysAgentPlan{CreatedAt: time.Now(), Task: "before"})
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if got := s.PutSysAgentPlan(model.SysAgentPlan{ID: id, Task: "after"}); got != 0 {
		t.Fatalf("failed update reported id %d", got)
	}
}
