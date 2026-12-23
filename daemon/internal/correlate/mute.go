package correlate

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sync"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
	"github.com/cavi-ai/secure-agent/daemon/internal/safefile"
)

// MuteStore persists operator dispositions: (rule, host) pairs the operator
// has said "stop telling me about" (typically after an advisor-benign
// verdict), optionally scoped to one agent. Same file discipline as the
// other override stores — JSON, 0600, atomic, corrupt-file-loud.
type MuteStore struct {
	path  string
	mu    sync.Mutex
	cache policyCache[map[string][]Mute]
}

// Mute is one muted host of a rule. An empty Agent mutes the pair for every
// agent. On disk an every-agent mute is the bare host string (the format
// before per-agent mutes); a scoped one is {"host","agent"}.
type Mute struct {
	Host  string `json:"host"`
	Agent string `json:"agent,omitempty"`
}

// Matches reports whether this mute covers host for agent.
func (m Mute) Matches(host, agent string) bool {
	return (m.Host == host || m.Host == "*") &&
		(m.Agent == "" || m.Agent == agent || config.CanonicalAgentName(m.Agent) == config.CanonicalAgentName(agent))
}

func (m Mute) MarshalJSON() ([]byte, error) {
	if m.Agent == "" {
		return json.Marshal(m.Host)
	}
	type plain Mute
	return json.Marshal(plain(m))
}

func (m *Mute) UnmarshalJSON(b []byte) error {
	var host string
	if err := json.Unmarshal(b, &host); err == nil {
		*m = Mute{Host: host}
		return nil
	}
	type plain Mute
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*m = Mute(p)
	return nil
}

func NewMuteStore(path string) *MuteStore {
	return &MuteStore{path: path}
}

// Load returns rule -> muted hosts, shared and read-only, treating unreadable
// policy as no mutes for event matching. Operator-facing reads should use
// LoadResult.
func (s *MuteStore) Load() map[string][]Mute {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

// LoadResult returns the full mute policy or an error without partial entries.
// A missing file is an empty policy; a later read can load a repaired file.
func (s *MuteStore) LoadResult() (map[string][]Mute, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked()
}

// Muted reports whether a mute covers (rule, host) for agent.
func (s *MuteStore) Muted(rule, host, agent string) bool {
	for _, m := range s.Load()[rule] {
		if m.Matches(host, agent) {
			return true
		}
	}
	return false
}

// loadLocked serves event matching from the cached policy; the result is
// shared and read-only.
func (s *MuteStore) loadLocked() map[string][]Mute {
	out, fresh, err := s.cache.get(s.path, s.readLocked)
	if err != nil {
		if fresh {
			log.Printf("correlate: WARNING: cannot load mutes (%v); dispositions are NOT applied until it is fixed", err)
		}
		return map[string][]Mute{}
	}
	return out
}

// readLocked keeps a missing policy distinct from one that cannot be loaded,
// so edits never replace unreadable or corrupt operator dispositions.
func (s *MuteStore) readLocked() (map[string][]Mute, error) {
	data, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return map[string][]Mute{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read mute policy %s: %w", s.path, err)
	}
	var out map[string][]Mute
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode mute policy %s: %w", s.path, err)
	}
	if out == nil {
		return nil, fmt.Errorf("mute policy %s must be a JSON object", s.path)
	}
	return out, nil
}

// Add records a disposition; an empty agent mutes every agent. Idempotent.
func (s *MuteStore) Add(rule, host, agent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readLocked()
	if err != nil {
		return err
	}
	want := Mute{Host: host, Agent: agent}
	for _, e := range m[rule] {
		if e == want {
			return nil
		}
	}
	m[rule] = append(m[rule], want)
	return safefile.WriteFileAtomic(s.path, mustJSON(m), 0o600)
}

// Remove deletes one disposition (unmute). Removing an absent entry is a no-op.
func (s *MuteStore) Remove(rule, host, agent string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readLocked()
	if err != nil {
		return err
	}
	drop := Mute{Host: host, Agent: agent}
	entries := m[rule]
	out := entries[:0]
	for _, e := range entries {
		if e != drop {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		delete(m, rule)
	} else {
		m[rule] = out
	}
	return safefile.WriteFileAtomic(s.path, mustJSON(m), 0o600)
}
