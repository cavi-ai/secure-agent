package mirrorchain

import (
	"bytes"
	"strings"
	"testing"
)

func TestSealLineAndVerifyRoundTrip(t *testing.T) {
	first, firstHash, err := SealLine([]byte(`{"event":"flag","id":1}`), Genesis)
	if err != nil {
		t.Fatalf("SealLine(first) failed: %v", err)
	}
	second, secondHash, err := SealLine([]byte(`{}`), firstHash)
	if err != nil {
		t.Fatalf("SealLine(empty object) failed: %v", err)
	}

	var chain bytes.Buffer
	chain.Write(first)
	chain.WriteByte('\n')
	chain.Write(second)
	chain.WriteByte('\n')

	res, err := Verify(&chain, "memory.jsonl")
	if err != nil {
		t.Fatalf("Verify failed: %v (res=%+v)", err, res)
	}
	if !res.Valid || res.Entries != 2 || res.HeadSHA256 != secondHash {
		t.Fatalf("unexpected verify result: %+v (want head=%s)", res, secondHash)
	}
}

func TestSealLineRejectsInvalidInputs(t *testing.T) {
	if _, _, err := SealLine([]byte(`{"a":1}`), "not-a-hash"); err == nil {
		t.Fatal("expected invalid prev_sha256 error")
	}
	for _, payload := range []string{"", "[]", `"str"`, `{bad`} {
		if _, _, err := SealLine([]byte(payload), Genesis); err == nil {
			t.Fatalf("expected invalid object error for %q", payload)
		}
	}
}

func TestSealLineRejectsOversizedPayloads(t *testing.T) {
	// Payload at or above maxMirrorLineBytes is rejected before JSON parsing/allocation.
	atLimit := []byte(`{"pad":"` + strings.Repeat("a", maxMirrorLineBytes) + `"}`)
	if _, _, err := SealLine(atLimit, Genesis); err == nil || !strings.Contains(err.Error(), "exceeds line limit") {
		t.Fatalf("expected line limit error for oversized payload, got %v", err)
	}

	// Payload slightly below maxMirrorLineBytes crosses the limit once prev_sha256 is embedded.
	prevField := `"prev_sha256":"` + Genesis + `"`
	padLen := maxMirrorLineBytes - len(`{"pad":""}`) - len(prevField) + 10
	crossesOnPrev := []byte(`{"pad":"` + strings.Repeat("b", padLen) + `"}`)
	if len(crossesOnPrev) >= maxMirrorLineBytes {
		t.Fatalf("test setup bug: expected payload under limit, got %d", len(crossesOnPrev))
	}
	if _, _, err := SealLine(crossesOnPrev, Genesis); err == nil || !strings.Contains(err.Error(), "exceeds line limit") {
		t.Fatalf("expected line limit error when prev_sha256 pushes entry over limit, got %v", err)
	}

	// Payload that fits after prev_sha256 but crosses the limit once entry_sha256 is embedded.
	padLenEntry := maxMirrorLineBytes - len(`{"pad":""}`) - len(prevField) - 1 - 10
	crossesOnEntry := []byte(`{"pad":"` + strings.Repeat("c", padLenEntry) + `"}`)
	if len(crossesOnEntry)+len(prevField)+2 >= maxMirrorLineBytes {
		t.Fatalf("test setup bug: expected withPrev under limit, got %d", len(crossesOnEntry)+len(prevField)+2)
	}
	if _, _, err := SealLine(crossesOnEntry, Genesis); err == nil || !strings.Contains(err.Error(), "exceeds line limit") {
		t.Fatalf("expected line limit error when entry_sha256 pushes entry over limit, got %v", err)
	}
}
