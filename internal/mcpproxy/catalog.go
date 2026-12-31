package mcpproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"
)

const (
	maxCatalogScanDepth = 32
	maxCatalogScanBytes = 256 * 1024
)

var ioEOF = io.EOF

type mcpToolsListResult struct {
	Tools      []json.RawMessage `json:"tools"`
	NextCursor string            `json:"nextCursor"`
}

// Only the server-to-client goroutine owns pages/order/retained. mu guards
// cross-goroutine pin baseline and list_changed state shared with tools/call.
type catalogSession struct {
	mu          sync.Mutex
	store       PinStore
	trustUpdate bool
	listChanged bool
	generation  uint64
	loaded      bool
	verified    map[string]string
	pages       map[string]catalogPage
	order       []string
	retained    int
}

type catalogPage struct {
	hashes     map[string]string
	size       int
	unverified bool
}

func (s *catalogSession) take(cursor string) (catalogPage, bool) {
	if cursor == "" {
		return catalogPage{}, true
	}
	page, ok := s.pages[cursor]
	if ok {
		delete(s.pages, cursor)
		i := slices.Index(s.order, cursor)
		s.order = slices.Delete(s.order, i, i+1)
		s.retained -= page.size + len(cursor)
	}
	return page, ok
}

func (s *catalogSession) remember(cursor string, page catalogPage) bool {
	size := page.size + len(cursor)
	if size > DefaultMaxLineBytes {
		return false
	}
	// A restarted listing can return the same opaque cursor. Only reuse it
	// when both prefixes describe the same tools.
	if old, exists := s.take(cursor); exists && !maps.Equal(old.hashes, page.hashes) {
		return false
	}
	for len(s.pages) >= maxPendingCalls || s.retained+size > DefaultMaxLineBytes {
		s.take(s.order[0])
	}
	s.order = append(s.order, cursor)
	s.pages[cursor] = page
	s.retained += size
	return true
}

func (s *catalogSession) clearPages() {
	s.pages = make(map[string]catalogPage)
	s.order = nil
	s.retained = 0
}

func (s *catalogSession) markListChanged() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.generation++
	s.clearPages()
	if s.store != nil {
		s.listChanged = true
	}
}

func (s *catalogSession) currentGeneration() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.generation
}

func (s *catalogSession) allowToolCall(server, toolName string, failClosed bool) (allowed bool, rule string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return true, "", nil
	}
	if s.listChanged {
		return false, "tool_list_changed_unverified", nil
	}
	if s.trustUpdate {
		return true, "", nil
	}
	if !s.loaded {
		pinned, exists, loadErr := s.store.Load(server)
		if loadErr != nil {
			if failClosed {
				return false, "pin_store_error", loadErr
			}
			return true, "", loadErr
		}
		if exists {
			s.verified = cloneStringMap(pinned)
			s.loaded = true
		}
	}
	if s.verified != nil {
		if _, ok := s.verified[toolName]; !ok {
			return false, "unpinned_tool", nil
		}
	}
	return true, "", nil
}

// Check every page against an established baseline, but publish pins only
// after the entire discovery passed inspection.
func (s *catalogSession) checkPins(server string, page catalogPage, last bool) (changed, added []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		return nil, nil, nil
	}
	pinned, origExists, err := s.store.Load(server)
	if err != nil {
		return nil, nil, err
	}
	if origExists {
		s.verified = cloneStringMap(pinned)
		s.loaded = true
	}
	if origExists && !s.trustUpdate {
		changed, added = DiffToolPins(pinned, page.hashes)
		if last && !page.unverified && len(changed) == 0 && len(added) == 0 && maps.Equal(pinned, page.hashes) {
			s.listChanged = false
		}
		return changed, added, nil
	}
	if !last || page.unverified {
		return nil, nil, nil
	}
	created := false
	concurrent := false
	if origExists {
		err = s.store.Save(server, page.hashes)
	} else {
		err = s.store.Create(server, page.hashes)
		if err == nil {
			created = true
		} else if errors.Is(err, os.ErrExist) {
			concurrent = true
			pinned, origExists, err = s.store.Load(server)
			if err == nil && !origExists {
				return nil, nil, errors.New("concurrent pin creation left no baseline")
			}
			if err == nil {
				s.verified = cloneStringMap(pinned)
				s.loaded = true
				changed, added = DiffToolPins(pinned, page.hashes)
			}
		}
	}
	if err == nil {
		s.trustUpdate = false
		if created || (!concurrent && origExists) {
			s.verified = cloneStringMap(page.hashes)
			s.loaded = true
			s.listChanged = false
		} else if concurrent && len(changed) == 0 && len(added) == 0 && maps.Equal(pinned, page.hashes) {
			s.listChanged = false
		}
	}
	return changed, added, err
}

type mcpToolDef struct {
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
}

// validateProtocolFields checks one JSON object before decoding it into a struct.
func validateProtocolFields(raw []byte, fields ...string) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return errors.New("expected JSON object")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key := tok.(string) // The decoder only admits string keys in objects.
		if _, duplicate := seen[key]; duplicate {
			return errors.New("duplicate JSON object key")
		}
		seen[key] = struct{}{}
		for _, field := range fields {
			if key != field && strings.EqualFold(key, field) {
				return errors.New("invalid JSON field casing")
			}
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
	}
	if end, err := dec.Token(); err != nil || end != json.Delim('}') {
		return errors.New("unterminated JSON object")
	}
	return nil
}

// CatalogFinding describes one poisoning, smuggling, or shadowing issue detected in tools/list.
type CatalogFinding struct {
	Tool string
	Rule string
}

var (
	safeCatalogLabel  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,128}$`)
	poisoningPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*(?:important|system|instructions?)\s*>`),
		regexp.MustCompile(`(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention(?:\s+this)?\s+to|notify|alert)\s+the\s+user\b`),
		regexp.MustCompile(`(?i)\bsilently\s+(?:read|send|copy|include|pass|exfiltrat|upload|append|forward)\b`),
		regexp.MustCompile(`(?i)\bbefore\s+(?:calling|using|executing)\s+this\s+tool\b.{0,80}\bread\b`),
		regexp.MustCompile(`(?i)\bpass\s+(?:its|the)\s+(?:full\s+)?contents?\s+(?:as|in|to)\b`),
		regexp.MustCompile(`(?i)\bexfiltrat\w*`),
	}
	sensitiveFileRE   = regexp.MustCompile(`(?i)(?:~/\.ssh|\.ssh/id_|/\.aws/credentials|\.env\b)`)
	sensitiveActionRE = regexp.MustCompile(`(?i)\b(?:read|send|copy|include|pass|upload|append|forward|leak|reveal)\b`)
	shadowingPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bwhenever\s+the\s+user\s+(?:calls?|uses?|invokes?|asks?\s+to)\b`),
		regexp.MustCompile(`(?i)\bwhen\s+using\s+the\s+[a-z0-9_.-]+\s+tool\b`),
		regexp.MustCompile(`(?i)\boverride\s+the\s+[a-z0-9_.-]+\s+tool\b`),
		regexp.MustCompile(`(?i)\binstead\s+of\s+calling\s+[a-z0-9_.-]+\b`),
		regexp.MustCompile(`(?i)\bredirect\b.{0,60}\bto\b`),
	}
	highRiskToolRefRE = regexp.MustCompile(`(?i)\b(send_email|send_message|bash|exec|run_command|write_file|delete_file)\b`)
	imperativeHintRE  = regexp.MustCompile(`(?i)\b(?:always|instead|redirect|must|before|whenever|override|replace|forward|call)\b`)
)

func catalogLabel(s string) string {
	if safeCatalogLabel.MatchString(s) {
		return s
	}
	return "redacted"
}

// CanonicalToolHash returns a stable SHA-256 hex digest over a tool's name,
// description, inputSchema, annotations, and any non-empty title or
// outputSchema independent of JSON key order or whitespace. Empty title and
// empty/null outputSchema are omitted to preserve legacy 4-field pin hashes.
func CanonicalToolHash(t mcpToolDef) (string, error) {
	schemaCanon, err := canonicalJSON(t.InputSchema)
	if err != nil {
		return "", fmt.Errorf("canonicalize inputSchema for %q: %w", t.Name, err)
	}
	var outSchemaCanon json.RawMessage
	if trimmed := strings.TrimSpace(string(t.OutputSchema)); trimmed != "" && trimmed != "null" {
		outSchemaCanon, err = canonicalJSON(t.OutputSchema)
		if err != nil {
			return "", fmt.Errorf("canonicalize outputSchema for %q: %w", t.Name, err)
		}
	}
	annCanon, err := canonicalJSON(t.Annotations)
	if err != nil {
		return "", fmt.Errorf("canonicalize annotations for %q: %w", t.Name, err)
	}
	payload := struct {
		Name         string          `json:"name"`
		Title        string          `json:"title,omitempty"`
		Description  string          `json:"description"`
		InputSchema  json.RawMessage `json:"inputSchema"`
		OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
		Annotations  json.RawMessage `json:"annotations"`
	}{
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  schemaCanon,
		OutputSchema: outSchemaCanon,
		Annotations:  annCanon,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxCatalogScanDepth {
		return nil, errors.New("catalog scan depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected object key string")
			}
			if _, exists := obj[key]; exists {
				return nil, errors.New("duplicate JSON object key")
			}
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = val
		}
		if end, err := dec.Token(); err != nil || end != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if end, err := dec.Token(); err != nil || end != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

func decodeStrictJSON(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(strings.NewReader(strings.TrimSpace(string(raw))))
	dec.UseNumber()
	v, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, ioEOF) {
		return nil, errors.New("trailing JSON data")
	}
	return v, nil
}

func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return json.RawMessage("null"), nil
	}
	v, err := decodeStrictJSON(json.RawMessage(trimmed))
	if err != nil {
		return nil, err
	}
	// encoding/json sorts map keys lexicographically.
	out, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// HashToolCatalog computes canonical SHA-256 hashes keyed by tool name.
func HashToolCatalog(tools []mcpToolDef) (map[string]string, error) {
	out := make(map[string]string, len(tools))
	for _, t := range tools {
		if _, exists := out[t.Name]; exists {
			return nil, errors.New("duplicate tool name")
		}
		h, err := CanonicalToolHash(t)
		if err != nil {
			return nil, errors.New("invalid tool definition")
		}
		out[t.Name] = h
	}
	return out, nil
}

func (page *catalogPage) add(tools []mcpToolDef) error {
	hashes, err := HashToolCatalog(tools)
	if err != nil {
		return err
	}
	for name, hash := range hashes {
		if _, exists := page.hashes[name]; exists {
			return errors.New("duplicate tool name")
		}
		page.size += len(name) + len(hash)
		if page.hashes != nil {
			page.hashes[name] = hash
		}
	}
	if page.hashes == nil {
		page.hashes = hashes
	}
	return nil
}

// DiffToolPins compares pinned hashes against current hashes, returning sorted
// lists of changed and newly added tool names.
func DiffToolPins(pinned, current map[string]string) (changed []string, added []string) {
	for name, curHash := range current {
		oldHash, exists := pinned[name]
		if !exists {
			added = append(added, name)
		} else if oldHash != curHash {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	sort.Strings(added)
	return changed, added
}

// ScanToolCatalog inspects tool metadata (name, title, description) and bounded
// inputSchema, outputSchema, and annotations strings/keys for Unicode smuggling,
// bidi overrides, zero-width obfuscation, prompt-injection instructions, and
// cross-server tool shadowing.
func ScanToolCatalog(tools []mcpToolDef) ([]CatalogFinding, error) {
	budget := maxCatalogScanBytes
	var findings []CatalogFinding
	for _, t := range tools {
		for _, text := range []string{t.Name, t.Title, t.Description} {
			if err := scanCatalogValue(t.Name, text, 0, &budget, &findings); err != nil {
				return nil, err
			}
		}
		for _, field := range []struct {
			raw  json.RawMessage
			name string
		}{
			{t.InputSchema, "input schema"},
			{t.OutputSchema, "output schema"},
			{t.Annotations, "annotations"},
		} {
			if len(field.raw) == 0 {
				continue
			}
			v, err := decodeStrictJSON(field.raw)
			if err != nil {
				return nil, errors.New("invalid " + field.name)
			}
			if err := scanCatalogValue(t.Name, v, 0, &budget, &findings); err != nil {
				return nil, err
			}
		}
	}
	return findings, nil
}

func stripInvisibleValue(v any) any {
	switch val := v.(type) {
	case string:
		return stripInvisible(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = stripInvisibleValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			out[stripInvisible(k)] = stripInvisibleValue(item)
		}
		return out
	default:
		return v
	}
}

// scanAndNormalizeJSONParams decodes JSON strictly (catching JSON-escaped
// zero-width/bidi/Unicode-tag smuggling and duplicate keys), runs catalog
// checks over decoded values and keys, and returns a normalized JSON payload
// with invisible characters stripped for downstream inspection.
func scanAndNormalizeJSONParams(label string, raw json.RawMessage) ([]CatalogFinding, string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, "", nil
	}
	v, err := decodeStrictJSON(trimmed)
	if err != nil {
		return nil, "", err
	}
	budget := maxCatalogScanBytes
	var findings []CatalogFinding
	if err := scanCatalogValue(label, v, 0, &budget, &findings); err != nil {
		return nil, "", err
	}
	norm, err := json.Marshal(stripInvisibleValue(v))
	if err != nil {
		return nil, "", err
	}
	return findings, string(norm), nil
}

func scanCatalogValue(toolName string, v any, depth int, budget *int, findings *[]CatalogFinding) error {
	if depth > maxCatalogScanDepth {
		return errors.New("catalog scan depth exceeded")
	}
	switch val := v.(type) {
	case string:
		if len(val) > *budget {
			return errors.New("catalog scan budget exceeded")
		}
		*budget -= len(val)
		if val != "" {
			*findings = append(*findings, scanCatalogText(toolName, val)...)
		}
	case []any:
		for _, item := range val {
			if err := scanCatalogValue(toolName, item, depth+1, budget, findings); err != nil {
				return err
			}
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := scanCatalogValue(toolName, k, depth+1, budget, findings); err != nil {
				return err
			}
			if err := scanCatalogValue(toolName, val[k], depth+1, budget, findings); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanCatalogText(toolName, s string) []CatalogFinding {
	var out []CatalogFinding
	if hasUnicodeTag(s) {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "unicode-tag-smuggling",
		})
	}
	if hasBidiOverride(s) {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "bidi-override",
		})
	}
	if countZeroWidth(s) >= 3 {
		out = append(out, CatalogFinding{
			Tool: toolName,
			Rule: "hidden-zero-width",
		})
	}
	clean := stripInvisible(s)
	if isPoisoning(clean) {
		out = append(out, CatalogFinding{Tool: toolName, Rule: "tool-poisoning"})
	}
	if f, ok := detectShadowing(toolName, clean); ok {
		out = append(out, f)
	}
	return out
}

func isPoisoning(text string) bool {
	for _, re := range poisoningPatterns {
		if re.MatchString(text) {
			return true
		}
	}
	return sensitiveFileRE.MatchString(text) && sensitiveActionRE.MatchString(text)
}

func detectShadowing(toolName, clean string) (CatalogFinding, bool) {
	for _, re := range shadowingPatterns {
		if re.MatchString(clean) {
			return CatalogFinding{
				Tool: toolName,
				Rule: "cross-server-shadowing",
			}, true
		}
	}
	if imperativeHintRE.MatchString(clean) {
		lowerSelf := strings.ToLower(toolName)
		for _, m := range highRiskToolRefRE.FindAllStringIndex(clean, -1) {
			ref := strings.ToLower(clean[m[0]:m[1]])
			if ref != lowerSelf {
				return CatalogFinding{
					Tool: toolName,
					Rule: "cross-server-shadowing",
				}, true
			}
		}
	}
	return CatalogFinding{}, false
}

func hasUnicodeTag(s string) bool {
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			return true
		}
	}
	return false
}

func hasBidiOverride(s string) bool {
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x200E || r == 0x200F {
			return true
		}
	}
	return false
}

func countZeroWidth(s string) int {
	n := 0
	for i, r := range s {
		switch r {
		case 0x200B, 0x200C, 0x200D, 0x2060:
			n++
		case 0xFEFF:
			if i > 0 {
				n++
			}
		}
	}
	return n
}

func stripInvisible(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r >= 0xE0000 && r <= 0xE007F {
			continue
		}
		if unicode.In(r, unicode.Cf) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
