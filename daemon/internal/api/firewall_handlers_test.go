package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/firewall"
)

func TestFirewallHandlersStandalone(t *testing.T) {
	t.Run("mode update with nil and non-nil writeMu", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			writeMu *sync.Mutex
		}{
			{name: "nil mutex", writeMu: nil},
			{name: "non-nil mutex", writeMu: &sync.Mutex{}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := testStore(t)
				engine, err := firewall.NewEngine(config.FirewallConfig{Mode: "block"}, []byte("test-salt"))
				if err != nil {
					t.Fatal(err)
				}
				modesPath := filepath.Join(t.TempDir(), "modes.json")
				modes := firewall.NewModeStore(modesPath)

				h := &firewallHandlers{
					fwEngine: engine,
					fwModes:  modes,
					store:    st,
					writeMu:  tc.writeMu,
				}

				req := httptest.NewRequest(http.MethodPost, "/firewall/mode", strings.NewReader(`{"rule":"aws-key","mode":"monitor"}`))
				w := httptest.NewRecorder()
				h.handleFirewallMode(w, req)
				if w.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
				}

				var resp map[string]any
				if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode response: %v", err)
				}
				if resp["status"] != "ok" || resp["rule"] != "aws-key" || resp["mode"] != "monitor" {
					t.Fatalf("unexpected response: %+v", resp)
				}
				if got := engine.RuleMode("aws-key").String(); got != "monitor" {
					t.Fatalf("engine RuleMode(aws-key) = %q, want monitor", got)
				}
				if got := modes.Load()["aws-key"]; got != "monitor" {
					t.Fatalf("persisted mode = %q, want monitor", got)
				}
				audit := st.RecentAudit(5)
				if len(audit) != 1 || audit[0].Action != "rule-mode" || audit[0].Rule != "aws-key" || audit[0].ToMode != "monitor" {
					t.Fatalf("unexpected audit entries: %+v", audit)
				}
			})
		}
	})

	t.Run("fingerprint reload", func(t *testing.T) {
		st := testStore(t)

		unconfigured := &firewallHandlers{store: st}
		req := httptest.NewRequest(http.MethodPost, "/firewall/fingerprints/reload", nil)
		w := httptest.NewRecorder()
		unconfigured.handleFingerprintReload(w, req)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("nil fwReload status = %d, want 503", w.Code)
		}

		reloaded := 0
		h := &firewallHandlers{
			fwReload: func() error {
				reloaded++
				return nil
			},
			store: st,
		}
		w2 := httptest.NewRecorder()
		h.handleFingerprintReload(w2, httptest.NewRequest(http.MethodPost, "/firewall/fingerprints/reload", nil))
		if w2.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", w2.Code, w2.Body.String())
		}
		if reloaded != 1 {
			t.Fatalf("reloaded = %d, want 1", reloaded)
		}
		if audit := st.RecentAudit(5); len(audit) != 1 || audit[0].Action != "fingerprint-reload" {
			t.Fatalf("unexpected audit entries: %+v", audit)
		}
	})

	t.Run("fingerprint ingest", func(t *testing.T) {
		st := testStore(t)
		h := &firewallHandlers{
			fwIngest: func() ([]string, error) {
				return []string{"/tmp/app.env:API_KEY", "/tmp/app.env:DB_PASS"}, nil
			},
			store: st,
		}
		w := httptest.NewRecorder()
		h.handleFingerprintIngest(w, httptest.NewRequest(http.MethodPost, "/firewall/fingerprints/ingest", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
		}
		var resp struct {
			Status     string   `json:"status"`
			Registered []string `json:"registered"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if resp.Status != "ok" || len(resp.Registered) != 2 {
			t.Fatalf("unexpected response: %+v", resp)
		}
		if audit := st.RecentAudit(5); len(audit) != 1 || audit[0].Action != "fingerprint-ingest" {
			t.Fatalf("unexpected audit entries: %+v", audit)
		}
	})

	t.Run("firewall sources GET and POST", func(t *testing.T) {
		st := testStore(t)
		dir := t.TempDir()
		sourcesPath := filepath.Join(dir, "sources.json")
		envFile := filepath.Join(dir, "local.env")
		if err := os.WriteFile(envFile, []byte("TOKEN=secret\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		ingestCalls := 0
		h := &firewallHandlers{
			fwSources:     firewall.NewSourceStore(sourcesPath),
			fwBaseSources: []string{"~/.env"},
			fwIngest: func() ([]string, error) {
				ingestCalls++
				return []string{envFile + ":TOKEN"}, nil
			},
			store: st,
		}

		body, err := json.Marshal(sourceRequest{Source: envFile, Op: "add"})
		if err != nil {
			t.Fatal(err)
		}
		postW := httptest.NewRecorder()
		h.handleFirewallSources(postW, httptest.NewRequest(http.MethodPost, "/firewall/sources", strings.NewReader(string(body))))
		if postW.Code != http.StatusOK {
			t.Fatalf("POST status = %d, want 200: %s", postW.Code, postW.Body.String())
		}
		if ingestCalls != 1 {
			t.Fatalf("ingestCalls = %d, want 1", ingestCalls)
		}

		getW := httptest.NewRecorder()
		h.handleFirewallSources(getW, httptest.NewRequest(http.MethodGet, "/firewall/sources", nil))
		if getW.Code != http.StatusOK {
			t.Fatalf("GET status = %d, want 200: %s", getW.Code, getW.Body.String())
		}
		var rows []sourceRow
		if err := json.Unmarshal(getW.Body.Bytes(), &rows); err != nil {
			t.Fatalf("decode rows: %v", err)
		}
		if len(rows) != 2 || rows[0].Origin != "config" || rows[0].Source != "~/.env" || rows[1].Origin != "user" || rows[1].Source != envFile {
			t.Fatalf("unexpected rows: %+v", rows)
		}
	})
}
