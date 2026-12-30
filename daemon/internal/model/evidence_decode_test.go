package model

import (
	"encoding/json"
	"testing"
)

func TestEvidenceItemDecodesObjectsOnly(t *testing.T) {
	var e EvidenceItem
	if err := json.Unmarshal([]byte(`{"kind":"read","label":"/work/credentials","sub":"sensitive read","pid":42}`), &e); err != nil || e.Kind != "read" || e.Label != "/work/credentials" || e.PID != 42 {
		t.Fatalf("object = %+v, %v", e, err)
	}
	for _, other := range []string{`"read ~/.aws/credentials"`, `42`} {
		var e EvidenceItem
		if err := json.Unmarshal([]byte(other), &e); err == nil {
			t.Fatalf("%s decoded as evidence: %+v", other, e)
		}
	}
}
