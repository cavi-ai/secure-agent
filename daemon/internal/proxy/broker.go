package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/safefile"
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

// CredentialBroker substitutes opaque placeholders in HTTPS headers for
// explicitly authorized hosts. It can reject placeholders in traffic visible
// to inspection, including a bounded sample of the body.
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
		secret, err := readBrokerSecret(s.SecretFile)
		if err != nil {
			return nil, fmt.Errorf("brokered secret %q: %w", name, err)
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

func readBrokerSecret(path string) (string, error) {
	f, err := safefile.OpenRegularNoFollow(path)
	if err != nil {
		return "", fmt.Errorf("open secret_file: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat secret_file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret_file permissions %o must be owner-only (e.g. 0600)", info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, brokerMaxSecretBytes+1))
	if err != nil {
		return "", fmt.Errorf("read secret_file: %w", err)
	}
	if len(raw) > brokerMaxSecretBytes {
		return "", fmt.Errorf("secret_file exceeds %d bytes", brokerMaxSecretBytes)
	}
	secret := strings.TrimSpace(string(raw))
	if secret == "" {
		return "", errors.New("secret_file is empty")
	}
	return secret, nil
}

// NewCredentialBroker validates and constructs a CredentialBroker from in-memory entries.
func NewCredentialBroker(entries []BrokerEntry) (*CredentialBroker, error) {
	normalized := make([]BrokerEntry, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimSpace(e.Name)
		if name == "" {
			return nil, errors.New("broker entry name is required")
		}
		if err := validatePlaceholder(e.Placeholder); err != nil {
			return nil, fmt.Errorf("broker entry %q: %w", name, err)
		}
		for _, other := range normalized {
			if strings.Contains(other.Placeholder, e.Placeholder) || strings.Contains(e.Placeholder, other.Placeholder) {
				return nil, fmt.Errorf("broker entry %q: overlapping placeholder", name)
			}
		}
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

// Apply scans req headers, the raw query string, and bodySample for registered
// placeholder tokens. Any placeholder sent to a host outside its AllowedHosts
// blocks the request without injecting any secret. Header substitution requires
// HTTPS and a request authority that matches the authenticated upstream host.
func (b *CredentialBroker) Apply(req *http.Request, targetHost string, bodySample []byte) (injected []string, blocked bool, matchedName string) {
	if b == nil || len(b.entries) == 0 || req == nil {
		return nil, false, ""
	}
	normTarget := normalizeBrokerHost(targetHost)
	rawQuery := ""
	if req.URL != nil {
		rawQuery = req.URL.RawQuery
	}

	var replacements []string
	for _, e := range b.entries {
		inHeader := headerContainsPlaceholder(req.Header, e.Placeholder)
		if !inHeader && !strings.Contains(rawQuery, e.Placeholder) && !bytes.Contains(bodySample, []byte(e.Placeholder)) {
			continue
		}
		if !hostMatchesAllowed(normTarget, e.AllowedHosts) ||
			(inHeader && (req.URL == nil || req.URL.Scheme != "https" || normalizeBrokerHost(req.Host) != normTarget)) {
			return nil, true, e.Name
		}
		if inHeader {
			replacements = append(replacements, e.Placeholder, e.Secret)
			injected = append(injected, e.Name)
		}
	}
	if len(replacements) > 0 {
		replacer := strings.NewReplacer(replacements...)
		for _, values := range req.Header {
			for i, value := range values {
				values[i] = replacer.Replace(value)
			}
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
		if target == a {
			return true
		}
	}
	return false
}
