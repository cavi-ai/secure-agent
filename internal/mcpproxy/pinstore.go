package mcpproxy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// PinStore persists per-server SHA-256 TOFU pins for MCP tool definitions.
type PinStore interface {
	Load(server string) (pins map[string]string, exists bool, err error)
	// Create publishes the first baseline or returns an error matching os.ErrExist.
	Create(server string, pins map[string]string) error
	Save(server string, pins map[string]string) error
}

// MemoryPinStore is a concurrency-safe in-memory PinStore used for session-scoped
// rug-pull detection when no disk PinStore is configured.
type MemoryPinStore struct {
	mu      sync.Mutex
	servers map[string]map[string]string
}

// NewMemoryPinStore creates an empty in-memory PinStore.
func NewMemoryPinStore() *MemoryPinStore {
	return &MemoryPinStore{servers: make(map[string]map[string]string)}
}

// Load returns a copy of the stored pins for server, if present.
func (m *MemoryPinStore) Load(server string) (map[string]string, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	src, ok := m.servers[server]
	if !ok {
		return nil, false, nil
	}
	return cloneStringMap(src), true, nil
}

// Create establishes a baseline without replacing an existing one.
func (m *MemoryPinStore) Create(server string, pins map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.servers[server]; exists {
		return os.ErrExist
	}
	m.servers[server] = cloneStringMap(pins)
	return nil
}

// Save stores a copy of pins for server.
func (m *MemoryPinStore) Save(server string, pins map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.servers[server] = cloneStringMap(pins)
	return nil
}

// FilePinStore persists per-server tool pins as owner-only JSON files inside Dir.
type FilePinStore struct {
	Dir string
}

// NewFilePinStore returns a FilePinStore storing pin files under dir.
func NewFilePinStore(dir string) *FilePinStore {
	return &FilePinStore{Dir: dir}
}

func (f *FilePinStore) pinPath(server string) (string, error) {
	if strings.TrimSpace(f.Dir) == "" {
		return "", errors.New("pin store directory is empty")
	}
	dir := filepath.Clean(f.Dir)
	name := safePinFilename(server)
	joined := filepath.Join(dir, name)
	rel, err := filepath.Rel(dir, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("pin file path escapes directory: %q", server)
	}
	return joined, nil
}

func safePinFilename(server string) string {
	s := strings.TrimSpace(server)
	if s == "" {
		s = "default"
	}
	sum := sha256.Sum256([]byte(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
			if b.Len() >= 32 {
				break
			}
		} else {
			b.WriteByte('_')
			if b.Len() >= 32 {
				break
			}
		}
	}
	prefix := strings.Trim(b.String(), "_")
	if prefix == "" {
		prefix = "server"
	}
	return fmt.Sprintf("%s-%s.json", prefix, hex.EncodeToString(sum[:8]))
}

type pinFileRecord struct {
	Server string            `json:"server"`
	Tools  map[string]string `json:"tools"`
}

// Load reads persisted pins for server from disk.
func (f *FilePinStore) Load(server string) (map[string]string, bool, error) {
	path, err := f.pinPath(server)
	if err != nil {
		return nil, false, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var rec pinFileRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return nil, false, fmt.Errorf("decode pin file %s: %w", filepath.Base(path), err)
	}
	if rec.Tools == nil {
		rec.Tools = make(map[string]string)
	}
	return rec.Tools, true, nil
}

// Create publishes a fully written pin file only if the destination is absent.
func (f *FilePinStore) Create(server string, pins map[string]string) error {
	return f.write(server, pins, false)
}

// Save writes pins for server atomically with 0600 permissions inside a 0700 directory.
func (f *FilePinStore) Save(server string, pins map[string]string) error {
	return f.write(server, pins, true)
}

func (f *FilePinStore) write(server string, pins map[string]string, replace bool) error {
	path, err := f.pinPath(server)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	rec := pinFileRecord{
		Server: server,
		Tools:  cloneStringMap(pins),
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".mcp-pin-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if !replace {
		// Linking within the same directory is atomic and never clobbers the
		// baseline another proxy may have published after our initial Load.
		return os.Link(tmpPath, path)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
