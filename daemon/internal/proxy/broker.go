package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
)

const (
	brokerPlaceholderPrefix = "sa_tok_"
	brokerPlaceholderMinLen = 16
	brokerMaxSecretBytes    = 16 * 1024
)

// BrokerEntry is one validated placeholder-to-secret binding scoped to AllowedHosts.
type BrokerEntry struct {
	Name         string
	Placeholder  string
	Secret       string
	AllowedHosts []string
}

// CredentialBroker replaces opaque agent-side placeholder tokens with real
// secrets on the wire only when the outbound destination host is authorized.
// If a placeholder appears on a request to any other host, the request is blocked.
type CredentialBroker struct {
	entries []BrokerEntry
}

// LoadCredentialBroker validates config entries and reads owner-only secret files.
func LoadCredentialBroker(specs []config.BrokeredSecret) (*CredentialBroker, error) {
	entries := make([]BrokerEntry, 0, len(specs))
	for _, s := range specs {
		name := strings.TrimSpace(s.Name)
		if name == "" {
			return nil, errors.New("brokered secret name is required")
		}
		if err := validatePlaceholder(s.Placeholder); err != nil {
			return nil, fmt.Errorf("brokered secret %q: %w", name, err)
		}
		if !filepath.IsAbs(s.SecretFile) {
			return nil, fmt.Errorf("brokered secret %q: secret_file must be an absolute path", name)
		}
		info, err := os.Lstat(s.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("brokered secret %q: stat secret_file: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("brokered secret %q: secret_file must be a regular file", name)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("brokered secret %q: secret_file permissions %o must be owner-only (e.g. 0600)", name, info.Mode().Perm())
		}
		if info.Size() > brokerMaxSecretBytes {
			return nil, fmt.Errorf("brokered secret %q: secret_file exceeds %d bytes", name, brokerMaxSecretBytes)
		}
		raw, err := os.ReadFile(s.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("brokered secret %q: read secret_file: %w", name, err)
		}
		secret := strings.TrimSpace(string(raw))
		if secret == "" {
			return nil, fmt.Errorf("brokered secret %q: secret_file is empty", name)
		}
		entries = append(entries, BrokerEntry{
			Name:         name,
			Placeholder:  s.Placeholder,
			Secret:       secret,
			AllowedHosts: s.AllowedHosts,
		})
	}
	return NewCredentialBroker(entries)
}

// NewCredentialBroker validates and constructs a CredentialBroker from in-memory entries.
func NewCredentialBroker(entries []BrokerEntry) (*CredentialBroker, error) {
	seen := make(map[string]struct{}, len(entries))
	normalized := make([]BrokerEntry, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			return nil, errors.New("broker entry name is required")
		}
		if err := validatePlaceholder(e.Placeholder); err != nil {
			return nil, fmt.Errorf("broker entry %q: %w", name, err)
		}
		if _, dup := seen[e.Placeholder]; dup {
			return nil, fmt.Errorf("broker entry %q: duplicate placeholder", name)
		}
		seen[e.Placeholder] = struct{}{}
		if e.Secret == "" {
			return nil, fmt.Errorf("broker entry %q: secret value is empty", name)
		}
		if len(e.AllowedHosts) == 0 {
			return nil, fmt.Errorf("broker entry %q: at least one allowed_host is required", name)
		}
		hosts := make([]string, 0, len(e.AllowedHosts))
		for _, h := range e.AllowedHosts {
			nh := normalizeBrokerHost(h)
			if nh == "" || isLoopbackBrokerHost(nh) {
				return nil, fmt.Errorf("broker entry %q: invalid allowed_host %q", name, h)
			}
			hosts = append(hosts, nh)
		}
		normalized = append(normalized, BrokerEntry{
			Name:         name,
			Placeholder:  e.Placeholder,
			Secret:       e.Secret,
			AllowedHosts: hosts,
		})
	}
	return &CredentialBroker{entries: normalized}, nil
}

func validatePlaceholder(p string) error {
	if !strings.HasPrefix(p, brokerPlaceholderPrefix) || len(p) < brokerPlaceholderMinLen {
		return fmt.Errorf("placeholder must start with %q and be at least %d characters", brokerPlaceholderPrefix, brokerPlaceholderMinLen)
	}
	if strings.ContainsAny(p, " \t\r\n") {
		return errors.New("placeholder must not contain whitespace")
	}
	return nil
}

// AllowedHosts returns the deduplicated, normalized host list across all entries.
func (b *CredentialBroker) AllowedHosts() []string {
	if b == nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, e := range b.entries {
		for _, h := range e.AllowedHosts {
			seen[h] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Apply scans req headers, query string, and bodySample for registered
// placeholder tokens. Any placeholder sent to a host outside its AllowedHosts
// blocks the request without injecting any secret. On authorized hosts,
// placeholders in request headers are substituted with the real secret in place.
func (b *CredentialBroker) Apply(req *http.Request, targetHost string, bodySample []byte) (injected []string, blocked bool, matchedName string) {
	if b == nil || len(b.entries) == 0 || req == nil {
		return nil, false, ""
	}
	normTarget := normalizeBrokerHost(targetHost)
	rawQuery := ""
	if req.URL != nil {
		rawQuery = req.URL.RawQuery
	}

	// First pass: block immediately if ANY placeholder targets an unauthorized host
	// anywhere in headers, query string, or body sample.
	for _, e := range b.entries {
		present := headerContainsPlaceholder(req.Header, e.Placeholder) ||
			strings.Contains(rawQuery, e.Placeholder) ||
			bytes.Contains(bodySample, []byte(e.Placeholder))
		if !present {
			continue
		}
		if !hostMatchesAllowed(normTarget, e.AllowedHosts) {
			return nil, true, e.Name
		}
	}

	// Second pass: all present placeholders are authorized for targetHost.
	// Inject real secrets into request headers only (never into logs).
	for _, e := range b.entries {
		replaced := false
		for key, values := range req.Header {
			for i, v := range values {
				if strings.Contains(v, e.Placeholder) {
					values[i] = strings.ReplaceAll(v, e.Placeholder, e.Secret)
					replaced = true
				}
			}
			if replaced {
				req.Header[key] = values
			}
		}
		if replaced {
			injected = append(injected, e.Name)
		}
	}
	return injected, false, ""
}

func headerContainsPlaceholder(h http.Header, placeholder string) bool {
	for _, values := range h {
		for _, v := range values {
			if strings.Contains(v, placeholder) {
				return true
			}
		}
	}
	return false
}

func normalizeBrokerHost(raw string) string {
	h := splitHostOnly(raw)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

func isLoopbackBrokerHost(h string) bool {
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		addr = addr.Unmap()
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}

func hostMatchesAllowed(target string, allowed []string) bool {
	if target == "" {
		return false
	}
	for _, a := range allowed {
		if target == a || strings.HasSuffix(target, "."+a) {
			return true
		}
	}
	return false
}
