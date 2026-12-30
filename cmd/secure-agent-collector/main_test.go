package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openTestStore(t *testing.T, dir string) *Store {
	t.Helper()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func openTestStoreWithLog(t *testing.T, log *jsonlLog) *Store {
	t.Helper()
	store, err := newStoreWithLog(log)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func testCollector(t *testing.T, secrets map[string]string) (*Collector, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	c := &Collector{
		cfg:   Config{Secrets: secrets, StoreDir: dir},
		store: openTestStore(t, dir),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hooks/secure-agent", c.handleHook)
	mux.HandleFunc("GET /fleet", c.handleFleet)
	mux.HandleFunc("GET /fleet/rules", c.handleFleetRules)
	mux.HandleFunc("GET /nodes/", func(w http.ResponseWriter, r *http.Request) {
		c.handleNodeEvents(w, r, 0)
	})
	mux.HandleFunc("GET /", c.handleOverview)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return c, srv
}

func sign(t *testing.T, secret string, body []byte) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func envelope(nodeID, kind string) []byte {
	b, _ := json.Marshal(Envelope{
		NodeID: nodeID, Kind: kind, TS: time.Now().UTC().Format(time.RFC3339Nano),
		Version: "v0.9.0-rc.1", Boot: "b", Seq: 1,
		Payload: json.RawMessage(`{"rule":"aws-key","summary":"Secret leaving in agent traffic"}`),
	})
	return b
}

func TestHookAcceptsSignedEnvelope(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret"})
	body := envelope("n1", "flag")
	req, _ := http.NewRequest("POST", srv.URL+"/hooks/secure-agent", bytes.NewReader(body))
	req.Header.Set("X-SecureAgent-Signature", sign(t, "s3cret", body))
	req.Header.Set("X-SecureAgent-Node", "n1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("signed post: %v status=%v", err, resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHookRejectsBadSignature(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret"})
	cases := map[string]func(*http.Request){
		"missing header": func(r *http.Request) { r.Header.Del("X-SecureAgent-Signature") },
		"wrong prefix":   func(r *http.Request) { r.Header.Set("X-SecureAgent-Signature", "md5=abc") },
		"wrong secret": func(r *http.Request) {
			r.Header.Set("X-SecureAgent-Signature", sign(t, "other-secret", envelope("n1", "flag")))
		},
		"unknown node": func(r *http.Request) { r.Header.Set("X-SecureAgent-Node", "ghost") },
	}
	for name, mutate := range cases {
		body := envelope("n1", "flag")
		req, _ := http.NewRequest("POST", srv.URL+"/hooks/secure-agent", bytes.NewReader(body))
		req.Header.Set("X-SecureAgent-Signature", sign(t, "s3cret", body))
		req.Header.Set("X-SecureAgent-Node", "n1")
		mutate(req)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d, want 401", name, resp.StatusCode)
		}
	}
	// Tampered body: valid signature over the original bytes, different bytes sent.
	body := envelope("n1", "flag")
	goodSig := sign(t, "s3cret", body)
	req, _ := http.NewRequest("POST", srv.URL+"/hooks/secure-agent", bytes.NewReader(envelope("n1", "guard")))
	req.Header.Set("X-SecureAgent-Signature", goodSig)
	req.Header.Set("X-SecureAgent-Node", "n1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered body: status=%d, want 401", resp.StatusCode)
	}
}

func TestHookRejectsNodeMismatch(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret", "n2": "s3cret2"})
	// Validly signed with n1's secret, but the envelope body claims to be n2:
	// a compromised n1 must not be able to poison n2's rollup.
	body, _ := json.Marshal(Envelope{NodeID: "n2", Kind: "flag", Version: "v1", Boot: "b", Seq: 1, Payload: json.RawMessage(`{}`)})
	req, _ := http.NewRequest("POST", srv.URL+"/hooks/secure-agent", bytes.NewReader(body))
	req.Header.Set("X-SecureAgent-Signature", sign(t, "s3cret", body)) // n1's secret (header node)
	req.Header.Set("X-SecureAgent-Node", "n1")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("node mismatch: status=%d, want 400", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestHookRejectsUnsequencedEnvelope(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret"})
	for _, env := range []Envelope{
		{NodeID: "n1", Kind: "flag", Version: "v1", Seq: 1, Payload: json.RawMessage(`{}`)},
		{NodeID: "n1", Kind: "flag", Version: "v1", Boot: "b", Payload: json.RawMessage(`{}`)},
	} {
		body, _ := json.Marshal(env)
		resp := post(t, srv, "s3cret", body, "n1")
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("boot %q seq %d: status = %d, want 400", env.Boot, env.Seq, resp.StatusCode)
		}
	}
	if page := get(t, srv.URL+"/fleet"); strings.Contains(page, "n1") {
		t.Fatalf("rejected envelope reached the rollup: %s", page)
	}
}

func TestStorePersistsAndReplays(t *testing.T) {
	dir := t.TempDir()
	s1 := openTestStore(t, dir)
	if err := s1.Append(sequenced(s1, Envelope{NodeID: "n1", Kind: "flag", Version: "v1", Payload: json.RawMessage(`{"rule":"aws-key"}`)})); err != nil {
		t.Fatal(err)
	}
	if err := s1.Append(sequenced(s1, Envelope{NodeID: "n1", Kind: "incident", Version: "v1", Payload: json.RawMessage(`{"summary":"Secret leaving in agent traffic"}`)})); err != nil {
		t.Fatal(err)
	}

	// Rollup reflects both.
	rollup := s1.Rollup()
	if rollupLen(rollup) != 1 || rollup[0].Flags != 1 || rollup[0].Incidents != 1 {
		t.Fatalf("rollup = %+v", rollup)
	}
	if rollup[0].LatestIncident != "Secret leaving in agent traffic" {
		t.Fatalf("latest incident = %q", rollup[0].LatestIncident)
	}

	// Store file is user-private.
	fi, _ := os.Stat(filepath.Join(dir, "n1.jsonl"))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("store perms = %v", fi.Mode().Perm())
	}

	// A fresh store replays the log into the same rollup.
	s2 := openTestStore(t, dir)
	r2 := s2.Rollup()
	if len(r2) != 1 || r2[0].Flags != 1 || r2[0].Incidents != 1 {
		t.Fatalf("replayed rollup = %+v", r2)
	}
}

// rollupLen is a tiny helper to keep the test above readable.
func rollupLen(states []*NodeState) int { return len(states) }

func TestQueryFiltersByKindNewestFirst(t *testing.T) {
	dir := t.TempDir()
	s := openTestStore(t, dir)
	for _, k := range []string{"flag", "guard", "flag", "incident"} {
		if err := s.Append(sequenced(s, Envelope{NodeID: "n1", Kind: k, Version: "v1", Payload: json.RawMessage(`{}`)})); err != nil {
			t.Fatal(err)
		}
	}
	got := s.Query("n1", map[string]bool{"flag": true}, 10)
	if len(got) != 2 {
		t.Fatalf("flag query = %d, want 2", len(got))
	}
	for _, rec := range got {
		if rec.Envelope.Kind != "flag" {
			t.Fatalf("kind filter leaked: %+v", rec.Envelope)
		}
	}
	all := s.Query("n1", nil, 10)
	if all[0].Envelope.Kind != "incident" { // newest first
		t.Fatalf("order = %+v, want incident first", all[0].Envelope)
	}
}

func TestSanitizeBlocksPathTraversal(t *testing.T) {
	if got := sanitize("../../etc/passwd"); strings.Contains(got, "/") || strings.Contains(got, "..") {
		t.Fatalf("sanitize leaked path separators: %q", got)
	}
	if sanitize("") != "unknown-node" {
		t.Fatal("empty node id must map to unknown-node")
	}
}

func TestOverviewRendersNodesAndStaleness(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret"})
	// Deliver one event so the node exists.
	body := envelope("n1", "flag")
	req, _ := http.NewRequest("POST", srv.URL+"/hooks/secure-agent", bytes.NewReader(body))
	req.Header.Set("X-SecureAgent-Signature", sign(t, "s3cret", body))
	req.Header.Set("X-SecureAgent-Node", "n1")
	http.DefaultClient.Do(req)

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)
	page := buf.String()
	if !strings.Contains(page, "n1") || !strings.Contains(page, "v0.9.0-rc.1") {
		t.Fatal("overview missing node card")
	}
	if strings.Contains(page, "gone quiet") {
		t.Fatal("fresh node flagged stale")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("overview missing nosniff")
	}
}

func TestFleetEndpointEmpty(t *testing.T) {
	_, srv := testCollector(t, map[string]string{"n1": "s3cret"})
	resp, _ := http.Get(srv.URL + "/fleet")
	buf := new(bytes.Buffer)
	buf.ReadFrom(resp.Body)
	if strings.TrimSpace(buf.String()) != "[]" {
		t.Fatalf("empty fleet = %q, want []", buf.String())
	}
}

func TestLogQueryIsolatesCollidingSanitizedNodeIDs(t *testing.T) {
	st := openTestStore(t, t.TempDir())
	var e1, e2 Envelope
	_ = json.Unmarshal(envelope("node.1", "flag"), &e1)
	_ = json.Unmarshal(envelope("node1", "flag"), &e2)
	if err := st.Append(e1); err != nil {
		t.Fatal(err)
	}
	if err := st.Append(e2); err != nil {
		t.Fatal(err)
	}
	got := st.Query("node1", map[string]bool{"flag": true}, 10)
	if len(got) != 1 || got[0].Envelope.NodeID != "node1" {
		t.Fatalf("query for node1 leaked colliding node: %+v", got)
	}
}

func TestParseSecretsFile(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.secrets")
	validBody := strings.Join([]string{
		"# fleet node secrets",
		"",
		"  n1 = first-secret  ",
		"n2=abc==",
		"  # trailing comment",
	}, "\n")
	if err := os.WriteFile(validPath, []byte(validBody), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := parseSecretsFile(validPath)
	if err != nil {
		t.Fatalf("valid secrets file failed: %v", err)
	}
	if got["n1"] != "first-secret" || got["n2"] != "abc==" || len(got) != 2 {
		t.Fatalf("unexpected parsed secrets: %+v", got)
	}

	for _, tc := range []struct {
		name    string
		content string
	}{
		{"missing equals", "n1-without-equals\n"},
		{"empty file", "\n"},
		{"comments only", "# only comments\n\n# another\n"},
		{"empty node id", "=secret-value\n"},
		{"whitespace node id", "   =secret-value\n"},
		{"empty secret", "n1=\n"},
		{"whitespace secret", "n1=   \t\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "_")+".secrets")
			if err := os.WriteFile(p, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if pairs, err := parseSecretsFile(p); err == nil {
				t.Fatalf("expected error for %s, got pairs=%+v", tc.name, pairs)
			}
		})
	}

	if pairs, err := parseSecretsFile(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatalf("expected error for missing file, got pairs=%+v", pairs)
	}
}

func TestVerifySignatureRejectsEmptySecret(t *testing.T) {
	body := []byte(`{"node_id":"n1"}`)
	forged := sign(t, "", body)
	if err := verifySignature(forged, body, ""); err == nil {
		t.Fatal("verifySignature accepted HMAC computed with empty secret")
	}
	if err := verifySignature(sign(t, "   ", body), body, "   "); err == nil {
		t.Fatal("verifySignature accepted HMAC computed with whitespace secret")
	}
}

func TestCollectorRejectsMalformedConfigOnStartup(t *testing.T) {
	if os.Getenv("SECURE_AGENT_TEST_MALFORMED_CONFIG") == "1" {
		flag.CommandLine = flag.NewFlagSet("secure-agent-collector", flag.ExitOnError)
		os.Args = []string{
			"secure-agent-collector",
			"-config", os.Getenv("SECURE_AGENT_TEST_CONFIG_PATH"),
			"-secrets", "test-node=test-signing-key",
			"-addr", "127.0.0.1:0",
			"-store", os.Getenv("SECURE_AGENT_TEST_COLLECTOR_STORE"),
		}
		main()
		return
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "bad.conf")
	const credentialFragment = "fixture-credential-fragment"
	if err := os.WriteFile(cfgPath, []byte("# node secrets\n\n"+credentialFragment+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "store")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCollectorRejectsMalformedConfigOnStartup$")
	cmd.Env = append(os.Environ(),
		"SECURE_AGENT_TEST_MALFORMED_CONFIG=1",
		"SECURE_AGENT_TEST_CONFIG_PATH="+cfgPath,
		"SECURE_AGENT_TEST_COLLECTOR_STORE="+store,
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("collector did not fail startup promptly on malformed -config; output=%s", out)
	}
	if err == nil || !strings.Contains(string(out), "secrets file: malformed line 3") {
		t.Fatalf("expected startup failure citing line 3 of the secrets file, got err=%v output=%s", err, out)
	}
	if strings.Contains(string(out), credentialFragment) {
		t.Fatal("startup diagnostics include the malformed credential contents")
	}
	if _, statErr := os.Stat(store); !os.IsNotExist(statErr) {
		t.Fatalf("malformed -config created store directory: %v", statErr)
	}
}

// An unknown -storage value stops startup before any store is created.
func TestCollectorRejectsUnknownStorageOnStartup(t *testing.T) {
	if os.Getenv("SECURE_AGENT_TEST_UNKNOWN_STORAGE") == "1" {
		flag.CommandLine = flag.NewFlagSet("secure-agent-collector", flag.ExitOnError)
		os.Args = []string{
			"secure-agent-collector",
			"-secrets", "test-node=test-signing-key",
			"-addr", "127.0.0.1:0",
			"-store", os.Getenv("SECURE_AGENT_TEST_COLLECTOR_STORE"),
			"-storage", "postgres",
		}
		main()
		return
	}

	store := filepath.Join(t.TempDir(), "store")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCollectorRejectsUnknownStorageOnStartup$")
	cmd.Env = append(os.Environ(),
		"SECURE_AGENT_TEST_UNKNOWN_STORAGE=1",
		"SECURE_AGENT_TEST_COLLECTOR_STORE="+store,
	)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("collector did not fail startup promptly on an unknown -storage; output=%s", out)
	}
	if err == nil || !strings.Contains(string(out), `unknown storage backend "postgres" (want jsonl or sqlite)`) {
		t.Fatalf("expected startup failure naming the storage backend, got err=%v output=%s", err, out)
	}
	if _, statErr := os.Stat(store); !os.IsNotExist(statErr) {
		t.Fatalf("unknown -storage created store directory: %v", statErr)
	}
}

func TestValidateReadAccessAndLoopback(t *testing.T) {
	for _, tc := range []struct {
		addr      string
		wantLoop  bool
		token     string
		wantValid bool
	}{
		{"127.0.0.1:9445", true, "", true},
		{"[::1]:9445", true, "", true},
		{"localhost:9445", true, "   ", true},
		{"0.0.0.0:9445", false, "", false},
		{"0.0.0.0:9445", false, "   ", false},
		{"0.0.0.0:9445", false, "tok", true},
		{"[::]:9445", false, "", false},
		{"[::]:9445", false, "tok", true},
		{":9445", false, "", false},
		{"192.0.2.1:9445", false, "", false},
		{"192.0.2.1:9445", false, "tok", true},
		{"invalid-addr", false, "", false},
		{"invalid-addr", false, "tok", true},
	} {
		if got := isLoopbackAddr(tc.addr); got != tc.wantLoop {
			t.Errorf("isLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.wantLoop)
		}
		err := Config{Addr: tc.addr, ReadToken: tc.token}.validateReadAccess()
		if (err == nil) != tc.wantValid {
			t.Errorf("Config{Addr:%q, ReadToken:%q}.validateReadAccess() err=%v, wantValid=%v", tc.addr, tc.token, err, tc.wantValid)
		}
	}
}

func TestLoadSecrets(t *testing.T) {
	dir := t.TempDir()
	validCfg := filepath.Join(dir, "nodes.conf")
	if err := os.WriteFile(validCfg, []byte("n1=from-file\nn2=keep-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	badCfg := filepath.Join(dir, "bad.conf")
	if err := os.WriteFile(badCfg, []byte("n1=\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := loadSecrets(validCfg, "n1=from-flag, n3 = extra==")
	if err != nil {
		t.Fatalf("loadSecrets valid file + flag override failed: %v", err)
	}
	if got["n1"] != "from-flag" || got["n2"] != "keep-me" || got["n3"] != "extra==" || len(got) != 3 {
		t.Fatalf("unexpected merged secrets: %+v", got)
	}

	if _, err := loadSecrets(badCfg, "n1=valid-flag"); err == nil {
		t.Fatal("malformed -config with valid -secrets must fail")
	}

	for _, raw := range []string{
		"n1=",
		"n1=  ",
		"=s1",
		"n1",
		"n1=s1,",
	} {
		t.Run(raw, func(t *testing.T) {
			if _, err := loadSecrets("", raw); err == nil {
				t.Fatalf("loadSecrets(%q) expected error, got nil", raw)
			}
		})
	}

	const credentialFragment = "fixture-credential-fragment"
	_, err = loadSecrets("", "n1=valid, ="+credentialFragment)
	if err == nil || !strings.Contains(err.Error(), "malformed -secrets entry 2") {
		t.Fatal("expected an error identifying the malformed second entry")
	}
	if strings.Contains(err.Error(), credentialFragment) {
		t.Fatal("flag diagnostics include the malformed credential contents")
	}
}
