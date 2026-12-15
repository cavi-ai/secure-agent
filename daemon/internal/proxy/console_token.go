package proxy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/cavi-ai/secure-agent/daemon/internal/apiroutes"
	"github.com/cavi-ai/secure-agent/daemon/internal/safefile"
)

// The console token gates the read/telemetry API surface exposed on the
// proxy's loopback HTTP port (what the browser console at /dashboard/ talks
// to). It is deliberately a DIFFERENT credential from the proxy token:
// agents routed through the proxy legitimately carry the proxy token in
// their environment, and must not be able to turn that into self-approval
// of guard prompts or telemetry reads. Only the menubar (same uid, reads
// the 0600 file) holds the console token.
var consoleToken atomic.Value // string

// LoadConsoleToken returns the per-install console token at path, creating a
// random 128-bit hex token (0600) if none exists. Mirrors LoadToken.
func LoadConsoleToken(path string) string {
	if b, err := os.ReadFile(path); err == nil {
		if t := strings.TrimSpace(string(b)); isHexToken(t) {
			consoleToken.Store(t)
			return t
		}
		log.Printf("proxy: existing console token malformed; regenerating")
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		log.Printf("proxy: random source failed; console API disabled: %v", err)
		return ""
	}
	t := hex.EncodeToString(buf)
	consoleToken.Store(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err == nil {
		if err := safefile.WriteFileAtomic(path, []byte(t+"\n"), 0o600); err != nil {
			log.Printf("proxy: WARNING: console token persist failed: %v", err)
		}
	}
	return t
}

// clearConsoleToken resets auth state; tests use it to isolate the global.
func clearConsoleToken() { consoleToken.Store("") }

// ConsoleToken returns the active console token (empty = console API disabled).
func ConsoleToken() string {
	if v, ok := consoleToken.Load().(string); ok {
		return v
	}
	return ""
}

const consoleTokenHeader = "X-SecureAgent-Console-Token"

// consoleAuthorized checks the same credential for every console endpoint,
// including the event stream.
func consoleAuthorized(r *http.Request) bool {
	want := ConsoleToken()
	return want != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get(consoleTokenHeader)), []byte(want)) == 1
}

// consoleOriginAllowed admits a console request only when its Host names
// this machine's loopback and any Origin is that same host: a page whose DNS
// name was rebound to 127.0.0.1 still sends its own name.
func consoleOriginAllowed(r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "http" && u.Host == r.Host
}

func refuseConsole(w http.ResponseWriter, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
}

// consoleAPIPaths is the exact endpoint set the embedded console (and only it)
// needs. Everything else on this listener stays proxy traffic.
//
// PARITY: the set is derived from apiroutes.Table (the single source of truth
// shared with the mux and the peer-role gate), so a route is added in exactly
// one place. TestConsoleAPIPathsCoverWebApp still asserts every path the
// console fetches is admitted — a missing path falls through to the
// proxy-token challenge (407) and the panel dies silently.
//
// isConsoleAPIPath answers the PATH question only (does this route belong to
// the console surface at all), using GET as the probe method: GET and HEAD
// pass on every Console: true route, so this is true exactly when some
// Console: true route matches p. serveHTTP uses it to pick the auth realm
// (console token vs. proxy token), then separately checks
// apiroutes.ConsoleAllowed(r.Method, p) to gate the actual method.
func isConsoleAPIPath(p string) bool {
	return apiroutes.ConsoleAllowed("GET", p)
}
