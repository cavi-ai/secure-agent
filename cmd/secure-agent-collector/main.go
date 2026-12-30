// Package collector receives secure-agent fleet webhooks, verifies their HMAC
// signatures, stores envelopes, and serves a merged multi-node
// rollup. It is a reference implementation of the fleet contract documented
// in docs/API.md — small enough to read in one sitting, complete enough to
// prove the node → collector path end to end.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/project"
)

// Envelope mirrors the fleet webhook body (daemon/internal/fleet).
type Envelope struct {
	NodeID  string `json:"node_id"`
	Kind    string `json:"kind"` // flag | incident | guard | status
	TS      string `json:"ts"`
	Version string `json:"version"`
	// Boot+Seq are the node's gap-detection coordinates: Boot identifies one
	// daemon run, Seq is a per-boot monotonic counter.
	Boot    string          `json:"boot,omitempty"`
	Seq     uint64          `json:"seq,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

func (env Envelope) hasSequence() bool {
	return env.Boot != "" && env.Seq != 0
}

// knownKinds bounds accepted kinds — unknown kinds are rejected, so a future
// node version cannot corrupt rollups. "status" is the heartbeat/posture
// envelope every node pushes regardless of its event subscriptions. "session"
// and "trace" carry the P1/P2 spine (opt-in per sink).
var knownKinds = map[string]bool{
	"flag": true, "incident": true, "guard": true, "status": true,
	"session": true, "trace": true, "integrity": true,
}

// Config is the collector's runtime configuration.
type Config struct {
	Addr      string            // listen address (default 127.0.0.1:9445)
	StoreDir  string            // store directory (default ~/.local/state/secure-agent-collector)
	Storage   string            // envelope storage backend: jsonl (default) or sqlite
	Secrets   map[string]string // node_id -> webhook secret
	ReadToken string            // bearer token for read endpoints; empty = loopback-only trust
}

func validateStorage(storage string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(storage))
	switch s {
	case "", "jsonl":
		return "jsonl", nil
	case "sqlite":
		return "sqlite", nil
	default:
		return "", fmt.Errorf("unknown storage backend %q (want jsonl or sqlite)", storage)
	}
}

func loadConfig() (Config, error) {
	cfg := Config{Addr: "127.0.0.1:9445", Storage: "jsonl"}
	home, _ := os.UserHomeDir()
	cfg.StoreDir = strings.TrimSuffix(home, "/") + "/.local/state/secure-agent-collector"

	var cfgPath string
	flag.StringVar(&cfgPath, "config", "", "path to a node secrets file: node_id=secret lines, # comments allowed (-secrets adds to it)")
	flag.StringVar(&cfg.Addr, "addr", cfg.Addr, "listen address")
	flag.StringVar(&cfg.StoreDir, "store", cfg.StoreDir, "store directory")
	flag.StringVar(&cfg.Storage, "storage", cfg.Storage, "envelope storage backend: jsonl or sqlite")
	var secretsRaw string
	flag.StringVar(&secretsRaw, "secrets", "", "node_id=secret pairs, comma-separated (e.g. n1=s3cret,n2=s3cret2)")
	flag.StringVar(&cfg.ReadToken, "read-token", os.Getenv("SECURE_AGENT_COLLECTOR_READ_TOKEN"),
		"bearer token for read endpoints (/fleet, /nodes/*, /); required for non-loopback binds")
	flag.Parse()

	storage, err := validateStorage(cfg.Storage)
	if err != nil {
		return Config{}, err
	}
	cfg.Storage = storage

	// Node secrets come from a flat file of "node_id=secret" lines, the
	// comma list, or both (the list wins on a repeated node id).
	secrets, err := loadSecrets(cfgPath, secretsRaw)
	if err != nil {
		return Config{}, err
	}
	cfg.Secrets = secrets
	return cfg, nil
}

// loadSecrets loads node webhook secrets from cfgPath (-config) and merges any
// comma-separated node_id=secret pairs from secretsRaw (-secrets), which win
// on repeated node IDs.
func loadSecrets(cfgPath, secretsRaw string) (map[string]string, error) {
	var secrets map[string]string
	if cfgPath != "" {
		pairs, err := parseSecretsFile(cfgPath)
		if err != nil {
			return nil, fmt.Errorf("secrets file: %w", err)
		}
		secrets = pairs
	}
	if secretsRaw != "" {
		if secrets == nil {
			secrets = map[string]string{}
		}
		for i, kv := range strings.Split(secretsRaw, ",") {
			kv = strings.TrimSpace(kv)
			k, v, ok := strings.Cut(kv, "=")
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			if !ok || k == "" || v == "" {
				return nil, fmt.Errorf("malformed -secrets entry %d (want non-empty node_id=secret)", i+1)
			}
			secrets[k] = v
		}
	}
	return secrets, nil
}

// parseSecretsFile reads "node_id=secret" lines (# comments allowed).
func parseSecretsFile(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pairs := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("malformed line %d (want non-empty node_id=secret)", i+1)
		}
		pairs[k] = v
	}
	if len(pairs) == 0 {
		return nil, errors.New("no node secrets configured")
	}
	return pairs, nil
}

// Collector wires config, store, and handlers.
type Collector struct {
	cfg   Config
	store *Store
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("collector: %v", err)
	}
	if err := cfg.validateReadAccess(); err != nil {
		log.Fatalf("collector: %v", err)
	}
	if err := os.MkdirAll(cfg.StoreDir, 0o700); err != nil {
		log.Fatalf("store dir: %v", err)
	}
	if len(cfg.Secrets) == 0 {
		log.Fatal("collector: no node secrets configured — use -secrets n1=secret,n2=secret or a secrets file")
	}

	store, err := NewStoreWithStorage(cfg.StoreDir, cfg.Storage)
	if err != nil {
		log.Fatalf("collector: open store: %v", err)
	}
	c := &Collector{cfg: cfg, store: store}

	log.Printf("secure-agent-collector listening on http://%s (storage: %s, nodes: %d)", cfg.Addr, cfg.Storage, len(cfg.Secrets))
	srv := newServer(cfg.Addr, c, defaultServerTimeouts)
	err = srv.ListenAndServe()
	if closeErr := store.Close(); closeErr != nil {
		log.Printf("collector: close store: %v", closeErr)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// newMux registers every collector route.
func newMux(c *Collector, writeTimeout time.Duration) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hooks/secure-agent", c.handleHook)
	mux.HandleFunc("GET /fleet", c.requireReadAuth(c.handleFleet))
	mux.HandleFunc("GET /fleet/rules", c.requireReadAuth(c.handleFleetRules))
	mux.HandleFunc("GET /fleet/sessions", c.requireReadAuth(c.handleFleetSessions))
	mux.HandleFunc("GET /nodes/", c.requireReadAuth(func(w http.ResponseWriter, r *http.Request) {
		c.handleNodeEvents(w, r, writeTimeout)
	}))
	mux.HandleFunc("GET /", c.requireReadAuth(c.handleOverview))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	return mux
}

// serverTimeouts bounds how long a connection may hold server resources.
type serverTimeouts struct {
	ReadHeader     time.Duration
	Read           time.Duration
	Write          time.Duration
	Idle           time.Duration
	MaxHeaderBytes int
}

// defaultServerTimeouts fits a 2 MiB signed envelope post. The node events
// handler starts its write budget once it has built the response.
var defaultServerTimeouts = serverTimeouts{
	ReadHeader:     5 * time.Second,
	Read:           30 * time.Second,
	Write:          30 * time.Second,
	Idle:           60 * time.Second,
	MaxHeaderBytes: 64 << 10,
}

// newServer builds the collector's HTTP server with the given limits.
func newServer(addr string, c *Collector, t serverTimeouts) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           newMux(c, t.Write),
		ReadHeaderTimeout: t.ReadHeader,
		ReadTimeout:       t.Read,
		WriteTimeout:      t.Write,
		IdleTimeout:       t.Idle,
		MaxHeaderBytes:    t.MaxHeaderBytes,
	}
}

func (c Config) validateReadAccess() error {
	if strings.TrimSpace(c.ReadToken) == "" && !isLoopbackAddr(c.Addr) {
		return errors.New("-read-token is required for a non-loopback listen address")
	}
	return nil
}

// isLoopbackAddr reports whether addr binds only to loopback.
func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false // :port binds all interfaces
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// requireReadAuth gates read endpoints on the configured bearer token. With no
// token configured only a loopback bind permits unauthenticated reads. A
// configured token is always enforced, including on loopback.
func (c *Collector) requireReadAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c.cfg.validateReadAccess() != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if c.cfg.ReadToken != "" {
			values := r.Header.Values("Authorization")
			if len(values) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			got, bearer := strings.CutPrefix(values[0], "Bearer ")
			if !bearer || subtle.ConstantTimeCompare([]byte(got), []byte(c.cfg.ReadToken)) != 1 {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

// verifySignature does a constant-time compare of the X-SecureAgent-Signature
// header against HMAC-SHA256(secret, body).
func verifySignature(header string, body []byte, secret string) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("empty node secret")
	}
	if header == "" {
		return errors.New("missing X-SecureAgent-Signature")
	}
	sig, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return errors.New("signature must be 'sha256=<hex>'")
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return errors.New("signature mismatch")
	}
	return nil
}

const maxEnvelopeBody = 2 << 20

// handleHook receives, verifies, and stores one envelope.
func (c *Collector) handleHook(w http.ResponseWriter, r *http.Request) {
	body := http.MaxBytesReader(w, r.Body, maxEnvelopeBody)
	raw, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}

	nodeID := r.Header.Get("X-SecureAgent-Node")
	secret, ok := c.cfg.Secrets[nodeID]
	if !ok {
		// Unknown node: 401 without leaking whether the id exists at all.
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := verifySignature(r.Header.Get("X-SecureAgent-Signature"), raw, secret); err != nil {
		log.Printf("hook: node %s rejected: %v", nodeID, err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		http.Error(w, "malformed envelope", http.StatusBadRequest)
		return
	}
	// Envelope node_id must agree with the attested header — a signed payload
	// claiming another node would poison that node's rollup.
	if env.NodeID != nodeID {
		http.Error(w, "node mismatch", http.StatusBadRequest)
		return
	}
	if !knownKinds[env.Kind] {
		http.Error(w, "unknown kind", http.StatusBadRequest)
		return
	}
	if !env.hasSequence() {
		http.Error(w, "missing sequence", http.StatusBadRequest)
		return
	}
	if env.Kind == "integrity" {
		env.Payload, err = project.NormalizeNotice(env.Payload)
		if err != nil {
			http.Error(w, "invalid integrity notice", http.StatusBadRequest)
			return
		}
	}

	if err := c.store.Append(env); err != nil {
		log.Printf("hook: store failed for node %s: %v", nodeID, err)
		http.Error(w, "store error", http.StatusInternalServerError)
		return
	}
	log.Printf("hook: node %s %s accepted", nodeID, env.Kind)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// handleFleet serves the merged multi-node rollup, ordered by operator
// priority (critical → attention → stale → all-clear → no status).
func (c *Collector) handleFleet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodes := c.store.Rollup()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(nodes)
}

// handleFleetRules serves the cross-node rule aggregation: which rules are
// firing, on how many of the fleet's nodes, with how much critical mass.
func (c *Collector) handleFleetRules(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c.store.RuleAggregates())
}

// handleFleetSessions serves the cross-node sessions view: every node's
// sessions with hostname and labels, live first.
func (c *Collector) handleFleetSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c.store.Sessions())
}

// handleNodeEvents replays one node's stored envelopes (newest first).
func (c *Collector) handleNodeEvents(w http.ResponseWriter, r *http.Request, writeTimeout time.Duration) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeID := strings.TrimPrefix(r.URL.Path, "/nodes/")
	nodeID = strings.TrimSuffix(nodeID, "/events")
	if _, known := c.cfg.Secrets[nodeID]; !known {
		http.Error(w, "unknown node", http.StatusNotFound)
		return
	}
	kinds := map[string]bool{}
	if k := r.URL.Query().Get("kind"); k != "" {
		kinds[k] = true
	}
	limit := eventsLimit(r.URL.Query().Get("limit"))

	// The JSONL query can scan the whole history before returning a page.
	// Start the write budget after the scan and JSON encoding.
	var dst io.Writer = w
	if writeTimeout > 0 {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		dst = &eventResponseWriter{w: w, timeout: writeTimeout}
	}
	events := c.store.Query(nodeID, kinds, limit)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(dst).Encode(events)
}

// Events page size: missing, unparsable, zero and negative values use the
// default; values above the maximum are clamped to it.
const (
	defaultEventsLimit = 100
	maxEventsLimit     = 1000
)

func eventsLimit(raw string) int {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defaultEventsLimit
	}
	return min(n, maxEventsLimit)
}

type eventResponseWriter struct {
	w       http.ResponseWriter
	timeout time.Duration
}

func (w *eventResponseWriter) Write(p []byte) (int, error) {
	if w.timeout > 0 {
		_ = http.NewResponseController(w.w).SetWriteDeadline(time.Now().Add(w.timeout))
		w.timeout = 0
	}
	return w.w.Write(p)
}
