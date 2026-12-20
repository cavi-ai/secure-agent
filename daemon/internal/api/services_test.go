package api

import (
	"path/filepath"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/correlate"
	"github.com/cavi-ai/secure-agent/daemon/internal/inference"
	"github.com/cavi-ai/secure-agent/internal/localservice"
)

func TestDomainServicesInterfaces(t *testing.T) {
	unwired := New(Deps{})
	var lmUnwired LocalModelService = unwired
	if lmUnwired.ManagedModelRuntime() != nil || lmUnwired.LocalInferenceMonitor() != nil {
		t.Fatalf("unwired LocalModelService should report nil runtime/monitor")
	}
	var secUnwired SecurityService = unwired
	if secUnwired.PolicyCorrelator() != nil || secUnwired.AllowlistStore() != nil || secUnwired.MuteStore() != nil || secUnwired.ExpectStore() != nil {
		t.Fatalf("unwired SecurityService should report nil stores")
	}
	var clUnwired CleanupService = unwired
	if clUnwired.WorktreeHunter() != nil || clUnwired.ClutterScanner() != nil {
		t.Fatalf("unwired CleanupService should report nil hunter/scanner")
	}

	dir := t.TempDir()
	mon := inference.New()
	allow := correlate.NewAllowlistStore(filepath.Join(dir, "allowlist.json"))
	mute := correlate.NewMuteStore(filepath.Join(dir, "mutes.json"))
	expect := correlate.NewExpectStore(filepath.Join(dir, "expected.json"))
	runtime := &localservice.ManagedRuntime{State: "running"}

	wired := New(Deps{
		ConfigPath: filepath.Join(dir, "config.yaml"),
		Inference:  mon,
		Advisors: AdvisorDeps{
			ManagedModel: func() *localservice.ManagedRuntime { return runtime },
		},
		Policy: PolicyDeps{
			Allowlist: allow,
			Mutes:     mute,
			Expected:  expect,
		},
	})

	var lm LocalModelService = wired
	if lm.LocalInferenceMonitor() != mon {
		t.Fatalf("LocalInferenceMonitor mismatch")
	}
	if lm.ManagedModelRuntime() != runtime {
		t.Fatalf("ManagedModelRuntime mismatch")
	}
	if lm.LocalModelServices() == nil {
		t.Fatalf("LocalModelServices should be initialized")
	}

	var sec SecurityService = wired
	if sec.AllowlistStore() != allow || sec.MuteStore() != mute || sec.ExpectStore() != expect {
		t.Fatalf("SecurityService stores mismatch")
	}
}
