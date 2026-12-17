// Package sandbox generates minimal macOS Seatbelt profiles and runtime
// environments that confine subprocess writes and force network egress through
// the local inspection proxy.
package sandbox

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const defaultNoProxy = "localhost,127.0.0.1,::1"

// Config describes the filesystem and proxy boundaries for one sandboxed run.
type Config struct {
	Workspace      string
	ProxyPort      int
	ProxyToken     string
	Inspect        bool
	CACertPath     string
	HomeDir        string
	ExtraWriteDirs []string
	DenyReadPaths  []string
}

// DefaultSensitiveDenyPaths returns sensitive user locations that sandboxed
// commands must not read or overwrite even inside or beside a workspace.
func DefaultSensitiveDenyPaths(homeDir string) []string {
	homeDir = strings.TrimSpace(homeDir)
	if homeDir == "" {
		return nil
	}
	return []string{
		filepath.Join(homeDir, ".ssh"),
		filepath.Join(homeDir, ".aws"),
		filepath.Join(homeDir, ".gnupg"),
		filepath.Join(homeDir, ".kube"),
		filepath.Join(homeDir, ".config", "gh"),
		filepath.Join(homeDir, ".netrc"),
		filepath.Join(homeDir, "Library", "Keychains"),
		filepath.Join(homeDir, ".config", "secure-agent"),
	}
}

func validateAbsPath(label, p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("%s path is required", label)
	}
	if strings.ContainsAny(p, "\x00\r\n") {
		return "", fmt.Errorf("%s path contains invalid control characters", label)
	}
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("%s path %q must be absolute", label, p)
	}
	return cleaned, nil
}

// resolveAlias resolves symlinks along the longest existing path prefix so
// macOS /tmp and /var aliases resolve to /private/tmp and /private/var even
// before the leaf exists.
func resolveAlias(cleaned string) []string {
	out := []string{cleaned}
	probe := cleaned
	var tail []string
	for {
		real, err := filepath.EvalSymlinks(probe)
		if err == nil {
			resolved := real
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			if resolved != cleaned {
				out = append(out, resolved)
			}
			return out
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			return out
		}
		tail = append(tail, filepath.Base(probe))
		probe = parent
	}
}

func seatbeltQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

func appendUniquePaths(dst []string, paths ...string) []string {
	for _, p := range paths {
		if p != "" && !slices.Contains(dst, p) {
			dst = append(dst, p)
		}
	}
	return dst
}

// SeatbeltProfile renders a minimal macOS sandbox-exec (Seatbelt) profile
// permitting reads of runtime libraries and binaries, restricting writes to
// the workspace and allowlisted paths, denying sensitive directories after the
// allow rules (last-rule-wins), and allowing outbound TCP solely to
// localhost:<ProxyPort>.
func SeatbeltProfile(cfg Config) (string, error) {
	ws, err := validateAbsPath("workspace", cfg.Workspace)
	if err != nil {
		return "", err
	}
	if cfg.ProxyPort < 1 || cfg.ProxyPort > 65535 {
		return "", fmt.Errorf("proxy_port must be 1-65535, got %d", cfg.ProxyPort)
	}

	writeDirs := appendUniquePaths(nil, resolveAlias(ws)...)
	for _, extra := range cfg.ExtraWriteDirs {
		if strings.TrimSpace(extra) == "" {
			continue
		}
		cleaned, err := validateAbsPath("extra write", extra)
		if err != nil {
			return "", err
		}
		writeDirs = appendUniquePaths(writeDirs, resolveAlias(cleaned)...)
	}
	for _, sysDir := range []string{"/private/tmp", "/tmp"} {
		writeDirs = appendUniquePaths(writeDirs, sysDir)
	}

	denyInput := cfg.DenyReadPaths
	if denyInput == nil {
		denyInput = DefaultSensitiveDenyPaths(cfg.HomeDir)
	}
	var denyPaths []string
	for _, dp := range denyInput {
		if strings.TrimSpace(dp) == "" {
			continue
		}
		cleaned, err := validateAbsPath("deny", dp)
		if err != nil {
			return "", err
		}
		denyPaths = appendUniquePaths(denyPaths, resolveAlias(cleaned)...)
	}

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(allow process-exec process-fork sysctl-read mach-lookup ipc-posix-shm-read-data file-ioctl)\n")
	b.WriteString("(allow signal (target self))\n")
	b.WriteString("(allow file-read* file-map-executable)\n")
	b.WriteString("(allow file-write*\n")
	for _, d := range writeDirs {
		fmt.Fprintf(&b, "  (subpath %s)\n", seatbeltQuote(d))
	}
	b.WriteString("  (literal \"/dev/null\")\n")
	b.WriteString("  (literal \"/dev/tty\")\n")
	b.WriteString("  (literal \"/dev/dtracehelper\"))\n")
	fmt.Fprintf(&b, "(allow network-outbound (remote tcp %s))\n", seatbeltQuote(fmt.Sprintf("localhost:%d", cfg.ProxyPort)))
	if len(denyPaths) > 0 {
		// Seatbelt applies last-matching-rule precedence, so sensitive denials
		// must follow the allow blocks above.
		b.WriteString("(deny file-read*\n")
		for _, p := range denyPaths {
			q := seatbeltQuote(p)
			fmt.Fprintf(&b, "  (subpath %s)\n  (literal %s)\n", q, q)
		}
		b.WriteString(")\n")
		b.WriteString("(deny file-write*\n")
		for _, p := range denyPaths {
			q := seatbeltQuote(p)
			fmt.Fprintf(&b, "  (subpath %s)\n  (literal %s)\n", q, q)
		}
		b.WriteString(")\n")
	}
	return b.String(), nil
}

// ParseSnippet extracts the loopback proxy port and bearer token from a
// generated agent-env.sh snippet.
func ParseSnippet(data []byte) (port int, token string, ok bool) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		k, v, hasEq := strings.Cut(line, "=")
		if !hasEq {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "HTTPS_PROXY" && k != "https_proxy" && k != "HTTP_PROXY" && k != "http_proxy" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && strings.HasPrefix(v, "'") && strings.HasSuffix(v, "'") {
			v = strings.ReplaceAll(v[1:len(v)-1], `'\''`, `'`)
		} else {
			v = strings.Trim(v, `"`)
		}
		u, err := url.Parse(v)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			continue
		}
		p, err := strconv.Atoi(u.Port())
		if err != nil || p < 1 || p > 65535 {
			continue
		}
		tok, _ := u.User.Password()
		return p, tok, true
	}
	return 0, "", false
}

func proxyURL(cfg Config) string {
	if cfg.ProxyToken == "" {
		return fmt.Sprintf("http://127.0.0.1:%d", cfg.ProxyPort)
	}
	user := "tunnel"
	if cfg.Inspect {
		user = "inspect"
	}
	return fmt.Sprintf("http://%s:%s@127.0.0.1:%d", user, cfg.ProxyToken, cfg.ProxyPort)
}

// Env returns a child environment with proxy variables pointing strictly at the
// local proxy port. Existing proxy variables are replaced cleanly.
func Env(base []string, cfg Config) []string {
	strip := map[string]bool{
		"HTTP_PROXY":  true,
		"HTTPS_PROXY": true,
		"http_proxy":  true,
		"https_proxy": true,
		"NO_PROXY":    true,
		"no_proxy":    true,
	}
	if cfg.CACertPath != "" {
		strip["NODE_EXTRA_CA_CERTS"] = true
	}
	out := make([]string, 0, len(base)+7)
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok && strip[k] {
			continue
		}
		out = append(out, entry)
	}
	pURL := proxyURL(cfg)
	out = append(out,
		"HTTP_PROXY="+pURL,
		"HTTPS_PROXY="+pURL,
		"http_proxy="+pURL,
		"https_proxy="+pURL,
		"NO_PROXY="+defaultNoProxy,
		"no_proxy="+defaultNoProxy,
	)
	if cfg.CACertPath != "" {
		out = append(out, "NODE_EXTRA_CA_CERTS="+cfg.CACertPath)
	}
	return out
}

// DefaultHome returns the current user home directory or empty on failure.
func DefaultHome() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}
