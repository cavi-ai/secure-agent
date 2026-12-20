package collect

import (
	"encoding/json"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/integrity"
)

func finalClaim(harness, id, line string, other func(string, string, time.Time)) (integrity.Claim, bool) {
	if id == "" || len(line) > 65536 {
		return integrity.Claim{}, false
	}
	var text, stamp string
	switch harness {
	case "claude":
		var r claudeRecord
		if json.Unmarshal([]byte(line), &r) != nil || r.Type != "assistant" || r.injected() || r.SessionID != id || r.Message.StopReason != "end_turn" {
			return integrity.Claim{}, false
		}
		for _, block := range claudeContents(r.Message.Content) {
			if block.Type == "thinking" {
				continue
			}
			if block.Type != "text" || text != "" {
				return integrity.Claim{}, false
			}
			text = block.Text
		}
		stamp = r.Timestamp
	case "codex":
		var r struct {
			Timestamp string `json:"timestamp"`
			Type      string `json:"type"`
			Payload   struct {
				Type string `json:"type"`
				Last string `json:"last_agent_message"`
			} `json:"payload"`
		}
		if json.Unmarshal([]byte(line), &r) != nil || r.Type != "event_msg" || r.Payload.Type != "task_complete" {
			return integrity.Claim{}, false
		}
		text, stamp = r.Payload.Last, r.Timestamp
	default:
		return integrity.Claim{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil {
		return integrity.Claim{}, false
	}
	if claim, ok := integrity.ParseClaim(text, at.UTC()); ok {
		return claim, true
	}
	if claim, ok := integrity.AdvisoryClaim(text, at.UTC()); ok {
		return claim, true
	}
	if other != nil && len(text) > 0 && len(text) <= 2048 {
		other(id, text, at.UTC())
	}
	return integrity.Claim{}, false
}
