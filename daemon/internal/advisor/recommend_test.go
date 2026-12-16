package advisor

import (
	"strings"
	"testing"
)

const gb = int64(1_000_000_000)

func recByID(recs []Recommendation, id string) (Recommendation, bool) {
	for _, r := range recs {
		if r.ID == id {
			return r, true
		}
	}
	return Recommendation{}, false
}

func recommended(recs []Recommendation) []string {
	var out []string
	for _, r := range recs {
		if r.Recommended {
			out = append(out, r.ID)
		}
	}
	return out
}

func TestFitThresholds(t *testing.T) {
	ram := uint64(100 * gb)
	for _, c := range []struct {
		bytes int64
		ram   uint64
		want  string
	}{
		{41 * gb, ram, "fits"},    // need 49.2 ≤ 50
		{42 * gb, ram, "tight"},   // need 50.4
		{62 * gb, ram, "tight"},   // need 74.4 ≤ 75
		{63 * gb, ram, "too-big"}, // need 75.6
		{0, ram, "unknown"},       // size unknown
		{10 * gb, 0, "unknown"},   // RAM unknown
	} {
		if got := fit(c.bytes, c.ram); got != c.want {
			t.Errorf("fit(%d, %d) = %s, want %s", c.bytes, c.ram, got, c.want)
		}
	}
}

// On a high-RAM Mac with Ollama models installed, a compact (<= 8 GB) installed
// model is preferred over heavy 27B/70B/125B models and managed downloads; heavy
// models remain listed as opt-in and marked heavy; embedding models never appear.
func TestRecommendPrefersInstalledCatalogFamily(t *testing.T) {
	m := Machine{Chip: "Apple M5 Max", RAMBytes: 137438953472}
	servers := []DiscoveredServer{{
		Endpoint: "http://127.0.0.1:11434", Kind: "ollama",
		Models: []string{"llama3.1:70b", "qwen3-embedding:8b", "qwen3.8-flash-next:125b-mlx", "qwen3.8:27b-mlx", "llama3.2:3b"},
		Sizes: map[string]int64{
			"qwen3.8:27b-mlx": 18174721847, "llama3.1:70b": 42520412561,
			"qwen3.8-flash-next:125b-mlx": 104852026135, "qwen3-embedding:8b": 4676805193,
			"llama3.2:3b": 2019393189,
		},
	}}
	recs := Recommend(m, servers)
	if got := recommended(recs); len(got) != 1 || got[0] != "llama3.2:3b" {
		t.Fatalf("recommended = %v, want [llama3.2:3b]", got)
	}
	if recs[0].ID != "llama3.2:3b" || recs[0].Source != "installed" || recs[0].Endpoint != "http://127.0.0.1:11434" || recs[0].Fit != "fits" {
		t.Fatalf("first = %+v", recs[0])
	}
	if r, ok := recByID(recs, "qwen3.8-flash-next:125b-mlx"); !ok || r.Fit != "too-big" {
		t.Fatalf("125b = %+v ok=%v, want too-big", r, ok)
	}
	if _, ok := recByID(recs, "qwen3-embedding:8b"); ok {
		t.Fatal("embedding model must not be offered")
	}
	if r, ok := recByID(recs, "mlx-community/Qwen3.8-27B-8bit"); !ok || r.Source != "managed" || r.Fit != "fits" || !strings.Contains(r.Note, "heavy for background use") {
		t.Fatalf("managed 27B-8bit = %+v ok=%v", r, ok)
	}
}

// With no server, the highest-rank compact (<= 8 GB) catalog model that fits
// cleanly in background memory is recommended rather than 27B/35B.
func TestRecommendManagedByRAM(t *testing.T) {
	if DefaultManagedModels[0] != "mlx-community/Qwen3.5-4B-MLX-4bit" {
		t.Fatalf("DefaultManagedModels[0] = %q, want Qwen3.5-4B-MLX-4bit", DefaultManagedModels[0])
	}
	for _, c := range []struct {
		ramGB uint64
		want  string
	}{
		{8, "mlx-community/Qwen3.5-4B-MLX-4bit"},
		{16, "mlx-community/Qwen3.5-4B-MLX-4bit"},
		{32, "mlx-community/Qwen3.5-9B-MLX-4bit"},
		{64, "mlx-community/Qwen3.5-9B-MLX-4bit"},
		{128, "mlx-community/Qwen3.5-9B-MLX-4bit"},
	} {
		recs := Recommend(Machine{RAMBytes: c.ramGB << 30}, nil)
		if got := recommended(recs); len(got) != 1 || got[0] != c.want {
			t.Errorf("%d GB: recommended %v, want %s", c.ramGB, got, c.want)
		}
		if len(recs) != len(Catalog) {
			t.Errorf("%d GB: %d recommendations, want the %d catalog models", c.ramGB, len(recs), len(Catalog))
		}
	}
	if r, _ := recByID(Recommend(Machine{RAMBytes: 8 << 30}, nil), "mlx-community/Qwen3.8-27B-4bit"); r.Fit != "too-big" {
		t.Fatalf("27B on 8 GB = %s, want too-big", r.Fit)
	}
}

// An unknown RAM size or an unknown model size never produces a heavy 27B
// recommendation over compact defaults.
func TestRecommendUnknownSizes(t *testing.T) {
	recs := Recommend(Machine{}, nil)
	if got := recommended(recs); len(got) != 0 {
		t.Fatalf("RAM unknown: recommended %v, want none", got)
	}
	for _, r := range recs {
		if r.Fit != "unknown" {
			t.Fatalf("RAM unknown: %s fit %s", r.ID, r.Fit)
		}
	}
	srv := []DiscoveredServer{{Endpoint: "http://127.0.0.1:8080", Kind: "openai-compatible", Models: []string{"qwen3.8-27b"}}}
	recs = Recommend(Machine{RAMBytes: 64 << 30}, srv)
	if r, ok := recByID(recs, "qwen3.8-27b"); !ok || r.Fit != "unknown" || r.Recommended {
		t.Fatalf("size-less server model = %+v ok=%v", r, ok)
	}
	if got := recommended(recs); len(got) != 1 || got[0] != "mlx-community/Qwen3.5-9B-MLX-4bit" {
		t.Fatalf("recommended %v, want the compact managed 9B", got)
	}
}

func TestMachineProfileReadsRAM(t *testing.T) {
	if m := MachineProfile(); m.RAMBytes == 0 {
		t.Fatalf("MachineProfile() = %+v, want RAM", m)
	}
}

// Component checkpoints, content hashes, and modified (safety-stripped) variants
// are never auto-recommended even when compact, and fall back to compact defaults.
func TestRecommendFiltersComponentsAndModifiedVariants(t *testing.T) {
	servers := []DiscoveredServer{{
		Endpoint: "http://127.0.0.1:11434", Kind: "ollama",
		Models: []string{"0555d34cb1ed80c0e61a5635194c70027b4c2ff3", "audio_tokenizer", "encoder", "spkr-verf",
			"qwen3.5-4b-uncensored", "qwen3.8:27b-mlx"},
		Sizes: map[string]int64{"qwen3.5-4b-uncensored": 3 * gb, "qwen3.8:27b-mlx": 18 * gb},
	}}
	recs := Recommend(Machine{RAMBytes: 128 << 30}, servers)
	for _, id := range []string{"0555d34cb1ed80c0e61a5635194c70027b4c2ff3", "audio_tokenizer", "encoder", "spkr-verf"} {
		if _, ok := recByID(recs, id); ok {
			t.Errorf("%s must not be offered", id)
		}
	}
	if got := recommended(recs); len(got) != 1 || got[0] != "mlx-community/Qwen3.5-9B-MLX-4bit" {
		t.Fatalf("recommended = %v, want compact managed 9B (never modified or 27B)", got)
	}
	if catalogRank("qwen3.5-4b-uncensored") != 0 || catalogRank("qwen3.8:27b-mlx") == 0 {
		t.Fatal("modified variant must not take the catalog family's rank")
	}
}

// A running mlx-agent / mlx-lm server without Ollama /api/tags sizes auto-recommends
// its compact (4B) installed model over a heavy 27B model or a fresh managed download.
func TestRecommendPrefersCompactMLXAgentAndCustomServer(t *testing.T) {
	servers := []DiscoveredServer{{
		Endpoint: "http://127.0.0.1:8000",
		Kind:     "mlx-agent",
		Models:   []string{"mlx-community/Qwen3.5-27B-MLX-4bit", "mlx-community/Qwen3.5-4B-MLX-4bit"},
	}}
	recs := Recommend(Machine{RAMBytes: 32 << 30}, servers)
	if got := recommended(recs); len(got) != 1 || got[0] != "mlx-community/Qwen3.5-4B-MLX-4bit" {
		t.Fatalf("recommended = %v, want [mlx-community/Qwen3.5-4B-MLX-4bit]", got)
	}
	if recs[0].Source != "installed" || recs[0].Endpoint != "http://127.0.0.1:8000" {
		t.Fatalf("top recommendation = %+v, want installed on mlx-agent", recs[0])
	}
}
