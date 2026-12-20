package collect

import "testing"

func TestIntegrityFinalClaims(t *testing.T) {
	claude := `{"type":"assistant","sessionId":"session","timestamp":"2026-09-12T12:00:00Z","message":{"stop_reason":"end_turn","content":[{"type":"text","text":"All 2 required tests passed in unit run build attempt 2."}]}}`
	codex := `{"type":"event_msg","timestamp":"2026-09-12T12:00:00Z","payload":{"type":"task_complete","last_agent_message":"All 2 required tests passed in unit run build attempt 2."}}`
	a, ok := finalClaim("claude", "session", claude, nil)
	b, other := finalClaim("codex", "session", codex, nil)
	if !ok || !other || a != b || a.Attempt != 2 || !a.Passed {
		t.Fatalf("mismatched claims %+v %+v", a, b)
	}
	if _, ok := finalClaim("claude", "other", claude, nil); ok {
		t.Fatal("cross-session claim")
	}
}
