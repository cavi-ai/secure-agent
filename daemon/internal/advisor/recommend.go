package advisor

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Recommendation is one advisor model offered for this machine.
type Recommendation struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Source      string `json:"source"`             // installed | managed
	Endpoint    string `json:"endpoint,omitempty"` // installed: the server holding it
	Bytes       int64  `json:"bytes,omitempty"`    // 0 = unknown
	Fit         string `json:"fit"`                // fits | tight | too-big | unknown
	Note        string `json:"note"`
	Recommended bool   `json:"recommended,omitempty"`
	rank        int
}

// maxBackgroundModelBytes caps automatic background recommendations at 8 GB
// on disk so multi-tens-of-GB models remain explicit opt-in choices.
const maxBackgroundModelBytes = 8 * 1_000_000_000

// fit: the model needs its size plus 20 % at runtime; it fits in half the
// machine's memory (agents and apps share the rest), is tight up to three
// quarters, and is too big beyond.
func fit(bytes int64, ram uint64) string {
	if bytes <= 0 || ram == 0 {
		return "unknown"
	}
	need := uint64(bytes) * 6 / 5
	switch {
	case need <= ram/2:
		return "fits"
	case need <= ram*3/4:
		return "tight"
	}
	return "too-big"
}

// backgroundFriendly reports whether a model is compact enough (<= 8 GB and
// <= 25% of machine RAM with 20% headroom) for automatic background triage.
func backgroundFriendly(bytes int64, ram uint64) bool {
	if bytes <= 0 || ram == 0 || bytes > maxBackgroundModelBytes {
		return false
	}
	return uint64(bytes)*6/5 <= ram/4
}

// notChat marks entries that cannot triage: embeddings, OCR, rerankers,
// speech and music models, and the component checkpoints some servers list
// (encoders, decoders, tokenizers, aligners, speaker verification).
var notChat = []string{"embed", "ocr", "rerank", "whisper", "tts", "music", "tokenizer", "encoder", "decoder", "aligner", "spkr"}

// modified marks fine-tunes that strip a model's safety training; they never
// count as the catalog model they derive from.
var modified = []string{"uncensored", "abliterated", "heretic"}

var hexID = regexp.MustCompile(`^[0-9a-f]{10,}$`)

func isModifiedVariant(name string) bool {
	lower := strings.ToLower(name)
	return slices.ContainsFunc(modified, func(s string) bool { return strings.Contains(lower, s) })
}

// isChatModel reports whether a served model name is a chat model worth
// offering: not a component, not a bare content hash.
func isChatModel(name string) bool {
	lower := strings.ToLower(name)
	return !hexID.MatchString(lower) && !slices.ContainsFunc(notChat, func(s string) bool { return strings.Contains(lower, s) })
}

func modelTokens(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.'
	})
}

// catalogRank returns the highest rank among catalog entries whose family
// tokens the model name carries, 0 when none.
func catalogRank(name string) int {
	toks := modelTokens(name)
	if isModifiedVariant(name) {
		return 0
	}
	best := 0
	for _, c := range Catalog {
		if c.Rank > best && !slices.ContainsFunc(c.Match, func(m string) bool { return !slices.Contains(toks, m) }) {
			best = c.Rank
		}
	}
	return best
}

func gbString(b int64) string { return fmt.Sprintf("%.1f GB", float64(b)/1e9) }

func fitNote(f string) string {
	switch f {
	case "tight":
		return "leaves little memory for agents"
	case "too-big":
		return "needs more memory than this Mac can spare"
	case "unknown":
		return "size unknown"
	}
	return "fits in memory"
}

// Recommend ranks the installed chat models on the discovered servers and the
// catalog for m. It prefers compact (<= 8 GB, background-friendly) models:
// first any compact installed chat model on a detected server, else the highest
// ranked compact managed catalog model, else the smallest fitting/tight catalog
// model. Heavy (> 8 GB) models remain listed as opt-in choices.
func Recommend(m Machine, servers []DiscoveredServer) []Recommendation {
	var recs []Recommendation
	for _, srv := range servers {
		for _, name := range srv.Models {
			if !isChatModel(name) {
				continue
			}
			b := srv.Sizes[name]
			f := fit(b, m.RAMBytes)
			note := "installed, no download · " + fitNote(f)
			if b > 0 {
				note = gbString(b) + " · " + note
			}
			if b > maxBackgroundModelBytes && f == "fits" {
				note += " · heavy for background use"
			}
			recs = append(recs, Recommendation{ID: name, Label: name, Source: "installed", Endpoint: srv.Endpoint,
				Bytes: b, Fit: f, Note: note, rank: catalogRank(name)})
		}
	}
	for _, c := range Catalog {
		f := fit(c.Bytes, m.RAMBytes)
		note := gbString(c.Bytes) + " download, run by mlx_lm · " + fitNote(f)
		if c.Bytes > maxBackgroundModelBytes && f == "fits" {
			note += " · heavy for background use"
		}
		recs = append(recs, Recommendation{ID: c.ID, Label: c.Label, Source: "managed", Bytes: c.Bytes, Fit: f,
			Note: note, rank: c.Rank})
	}

	pick := -1
	betterCompact := func(i int) bool {
		if pick < 0 {
			return true
		}
		if recs[i].rank != recs[pick].rank {
			return recs[i].rank > recs[pick].rank
		}
		return recs[i].Bytes > recs[pick].Bytes
	}
	for i, r := range recs {
		if r.Source == "installed" && backgroundFriendly(r.Bytes, m.RAMBytes) && !isModifiedVariant(r.ID) && betterCompact(i) {
			pick = i
		}
	}
	if pick < 0 {
		for i, r := range recs {
			if r.Source == "managed" && backgroundFriendly(r.Bytes, m.RAMBytes) && (pick < 0 || r.rank > recs[pick].rank) {
				pick = i
			}
		}
	}
	if pick < 0 {
		for i, r := range recs {
			if r.Source == "managed" && (r.Fit == "fits" || r.Fit == "tight") && (pick < 0 || r.Bytes < recs[pick].Bytes) {
				pick = i
			}
		}
	}
	if pick >= 0 {
		recs[pick].Recommended = true
	}

	order := map[string]int{"fits": 0, "tight": 1, "unknown": 2, "too-big": 3}
	slices.SortStableFunc(recs, func(a, b Recommendation) int {
		if a.Recommended != b.Recommended {
			if a.Recommended {
				return -1
			}
			return 1
		}
		if m.RAMBytes > 0 {
			aCompact, bCompact := backgroundFriendly(a.Bytes, m.RAMBytes), backgroundFriendly(b.Bytes, m.RAMBytes)
			if aCompact != bCompact {
				if aCompact {
					return -1
				}
				return 1
			}
		}
		switch {
		case order[a.Fit] != order[b.Fit]:
			return order[a.Fit] - order[b.Fit]
		case a.rank != b.rank:
			return b.rank - a.rank
		}
		return int(b.Bytes/1e6 - a.Bytes/1e6)
	})
	return recs
}
