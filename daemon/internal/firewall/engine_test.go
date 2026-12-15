package firewall

import (
	"strings"
	"testing"

	"github.com/cavi-ai/secure-agent/daemon/internal/config"
)

func testEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngine(config.FirewallConfig{
		Mode: "monitor",
		Patterns: []config.PatternConfig{
			{ID: "aws-key", Type: TypeCloudKey, Re: `AKIA[0-9A-Z]{16}`, Mode: "block"},
			{ID: "anthropic-key", Type: TypeVendorKey, Re: `sk-ant-[A-Za-z0-9_-]{24,}`, Mode: "monitor"},
		},
		Entropy: config.EntropyConfig{Enabled: false},
		Vendors: map[string]config.VendorConfig{
			"claude": {Hosts: []string{"api.anthropic.com"}, AuthHeader: "authorization"},
		},
		Context: config.ContextConfig{AllowOwnVendorAuth: true, TreatBodySecretAsLeak: true},
	}, []byte("salt"))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestInspectLegitVendorAuthAllows(t *testing.T) {
	e := testEngine(t)
	d := e.Inspect(Request{
		Agent: "claude", Host: "api.anthropic.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"authorization": "Bearer sk-ant-abcdefghijklmnopqrstuvwxyz012345"},
	})
	if d.Action != ActionAllow {
		t.Fatalf("own vendor auth must allow, got %v (%+v)", d.Action, d.Findings)
	}
}

func TestInspectSecretToForeignHostBlocksInBlockMode(t *testing.T) {
	e := testEngine(t)
	d := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte(`{"log":"key=AKIAIOSFODNN7EXAMPLE"}`),
	})
	if d.Action != ActionBlock {
		t.Fatalf("aws key (block mode) to foreign host must block, got %v (%+v)", d.Action, d.Findings)
	}
}

func TestSetFingerprintsActivatesRegistry(t *testing.T) {
	e := testEngine(t) // built with salt []byte("salt"), no fingerprints
	secret := "s3cr3t-value-abcdefghijklmnop"
	req := Request{Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte("dump: " + secret)}

	for _, f := range e.Inspect(req).Findings {
		if f.Hit.Layer == LayerFingerprint {
			t.Fatal("no fingerprint should match before registration")
		}
	}

	e.SetFingerprints([]config.Fingerprint{
		{ID: "fp1", Type: TypeEnvValue, Len: len(secret), HMAC: Fingerprint([]byte("salt"), secret)},
	})

	found := false
	for _, f := range e.Inspect(req).Findings {
		if f.Hit.Layer == LayerFingerprint && f.Hit.RuleID == "fp1" && f.Verdict.Kind == VerdictLeak {
			found = true
		}
	}
	if !found {
		t.Fatal("registered fingerprint should be detected as a leak after SetFingerprints")
	}
}

func TestSetRuleModePromotesToBlock(t *testing.T) {
	e := testEngine(t) // anthropic-key starts in monitor mode
	leak := Request{Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte("sk-ant-abcdefghijklmnopqrstuvwxyz012345")}

	if d := e.Inspect(leak); d.Action != ActionWouldBlock {
		t.Fatalf("pre-promote: want would-block, got %v", d.Action)
	}

	e.SetRuleMode("anthropic-key", ModeBlock)
	if e.RuleMode("anthropic-key") != ModeBlock {
		t.Fatal("RuleMode should reflect the promotion")
	}
	if d := e.Inspect(leak); d.Action != ActionBlock {
		t.Fatalf("post-promote: want block, got %v", d.Action)
	}
}

func TestEngineStatsTally(t *testing.T) {
	e := testEngine(t) // aws-key: block mode, anthropic-key: monitor mode

	// block-mode leak (aws key in body to foreign host)
	e.Inspect(Request{Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte("AKIAIOSFODNN7EXAMPLE")})
	// monitor-mode leak (anthropic key in body)
	e.Inspect(Request{Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte("sk-ant-abcdefghijklmnopqrstuvwxyz012345")})
	// legit (anthropic key in auth header to its vendor host)
	e.Inspect(Request{Agent: "claude", Host: "api.anthropic.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"authorization": "Bearer sk-ant-abcdefghijklmnopqrstuvwxyz012345"}})

	st := e.Stats()
	if st["aws-key"].Blocked != 1 {
		t.Fatalf("aws-key blocked = %d, want 1 (%+v)", st["aws-key"].Blocked, st)
	}
	if st["anthropic-key"].WouldBlock != 1 {
		t.Fatalf("anthropic-key would_block = %d, want 1 (%+v)", st["anthropic-key"].WouldBlock, st)
	}
	if st["anthropic-key"].Legit != 1 {
		t.Fatalf("anthropic-key legit = %d, want 1 (%+v)", st["anthropic-key"].Legit, st)
	}
	if st["aws-key"].Mode != "block" {
		t.Fatalf("aws-key mode = %q, want block", st["aws-key"].Mode)
	}
	if st["anthropic-key"].Mode != "monitor" {
		t.Fatalf("anthropic-key mode = %q, want monitor", st["anthropic-key"].Mode)
	}
}

func TestInspectMonitorLeakWouldBlockNotBlock(t *testing.T) {
	e := testEngine(t)
	d := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Body: []byte("sk-ant-abcdefghijklmnopqrstuvwxyz012345"),
	})
	if d.Action != ActionWouldBlock {
		t.Fatalf("monitor-mode leak must be would-block, got %v (%+v)", d.Action, d.Findings)
	}
}

func TestRuleIDsOfTypeListsConfiguredPatterns(t *testing.T) {
	e := testEngine(t)
	got := e.RuleIDsOfType(TypeVendorKey)
	if len(got) != 1 || got[0] != "anthropic-key" {
		t.Fatalf("vendor-key ids = %v, want [anthropic-key]", got)
	}
	got = e.RuleIDsOfType(TypeCloudKey)
	if len(got) != 1 || got[0] != "aws-key" {
		t.Fatalf("cloud-key ids = %v, want [aws-key]", got)
	}
}

func TestStatsIncludesIdlePatternsWithType(t *testing.T) {
	e := testEngine(t)
	st := e.Stats()
	if st["anthropic-key"].Type != TypeVendorKey {
		t.Fatalf("anthropic-key type = %q, want %s", st["anthropic-key"].Type, TypeVendorKey)
	}
	if st["aws-key"].Type != TypeCloudKey {
		t.Fatalf("aws-key type = %q, want %s", st["aws-key"].Type, TypeCloudKey)
	}
	if st["anthropic-key"].Mode != "monitor" {
		t.Fatalf("idle anthropic-key mode = %q, want monitor", st["anthropic-key"].Mode)
	}
}

// ScanText finds a registered secret through its base64 encoding inside a JSON
// transcript line (fingerprint layer) and a typed key (pattern layer), and
// leaves the per-rule tallies untouched: it is not a proxied request.
func TestScanTextFindsFingerprintAndPatternHits(t *testing.T) {
	e := testEngine(t)
	secret := "s3cr3t-value-abcdefghijklmnop"
	e.SetFingerprints([]config.Fingerprint{
		{ID: "fp1", Type: TypeEnvValue, Len: len(secret), HMAC: Fingerprint([]byte("salt"), secret)},
	})

	line := `{"type":"tool_result","content":"env dump ` + base64Std(secret) + ` done"}`
	var fp *Hit
	for _, h := range e.ScanText(line) {
		if h.RuleID == "fp1" {
			fp = &h
		}
	}
	if fp == nil || fp.Layer != LayerFingerprint {
		t.Fatalf("base64-encoded registered secret: want fingerprint hit fp1, got %+v", fp)
	}

	var pat *Hit
	for _, h := range e.ScanText(`{"type":"assistant","text":"key=AKIAIOSFODNN7EXAMPLE"}`) {
		if h.RuleID == "aws-key" {
			pat = &h
		}
	}
	if pat == nil || pat.Layer != LayerPattern {
		t.Fatalf("typed key: want pattern hit aws-key, got %+v", pat)
	}

	if s := e.Stats()["aws-key"]; s.WouldBlock+s.Blocked+s.Legit+s.Suspect != 0 {
		t.Fatalf("ScanText must not tally, got %+v", s)
	}
	if got := e.ScanText(""); got != nil {
		t.Fatalf("empty text: want no hits, got %+v", got)
	}
}

// ScanText never runs the entropy layer: text that only trips entropy in
// Scan yields nothing, while a typed pattern still hits in both.
func TestScanTextSkipsEntropyLayer(t *testing.T) {
	e, err := NewEngine(config.FirewallConfig{
		Mode: "monitor",
		Patterns: []config.PatternConfig{
			{ID: "aws-key", Type: TypeCloudKey, Re: `AKIA[0-9A-Z]{16}`, Mode: "monitor"},
		},
		Entropy: config.EntropyConfig{Enabled: true, MinLen: 20, MinBits: 4.0, Mode: "monitor"},
	}, []byte("salt"))
	if err != nil {
		t.Fatal(err)
	}

	random := "value=Zx9Kq2Lm8Pv4Rt6Wy1Bn3Df5Gh7Jk secret"
	if hits := e.det.Scan(random); len(hits) != 1 || hits[0].Layer != LayerEntropy {
		t.Fatalf("Scan: want exactly one entropy hit, got %+v", hits)
	}
	if hits := e.ScanText(random); len(hits) != 0 {
		t.Fatalf("ScanText: want no hits on entropy-only text, got %+v", hits)
	}

	typed := "key=AKIAIOSFODNN7EXAMPLE"
	for name, hits := range map[string][]Hit{"Scan": e.det.Scan(typed), "ScanText": e.ScanText(typed)} {
		found := false
		for _, h := range hits {
			if h.RuleID == "aws-key" && h.Layer == LayerPattern {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: want aws-key pattern hit, got %+v", name, hits)
		}
	}
}

// Mask replaces every fingerprint and typed-pattern hit with a marker naming
// its rule, and reports clean only when a rescan of the result finds nothing.
func TestMaskRedactsHitsAndReportsWhatRemains(t *testing.T) {
	e := testEngine(t)
	secret := "s3cr3t-value-" + "abcdefghijklmnop"
	e.SetFingerprints([]config.Fingerprint{
		{ID: "fp1", Type: TypeEnvValue, Len: len(secret), HMAC: Fingerprint([]byte("salt"), secret)},
	})

	masked, clean := e.Mask(`{"content":"export TOKEN=` + secret + ` done"}`)
	if !clean || strings.Contains(masked, secret) || !strings.Contains(masked, "[REDACTED:fp1]") {
		t.Fatalf("registered token: masked=%q clean=%v", masked, clean)
	}

	key := "AKIA" + "IOSFODNN7EXAMPLE"
	masked, clean = e.Mask(`{"text":"key=` + key + `"}`)
	if !clean || strings.Contains(masked, key) || !strings.Contains(masked, "[REDACTED:aws-key]") {
		t.Fatalf("typed key: masked=%q clean=%v", masked, clean)
	}

	masked, clean = e.Mask(`{"content":"env dump ` + base64Std(secret) + ` done"}`)
	if clean {
		t.Fatalf("a secret present only encoded must leave clean=false, masked=%q", masked)
	}

	plain := `{"type":"assistant","text":"ran go test ./..."}`
	if masked, clean = e.Mask(plain); !clean || masked != plain {
		t.Fatalf("plain text: masked=%q clean=%v", masked, clean)
	}
}

func TestMaskPreservesDistinctFingerprintMarkers(t *testing.T) {
	e := testEngine(t)
	const short = "fixture-alpha"
	const long = short + "-plus"
	e.SetFingerprints([]config.Fingerprint{
		{ID: "short", Type: TypeEnvValue, Len: len(short), HMAC: Fingerprint([]byte("salt"), short)},
		{ID: "long", Type: TypeEnvValue, Len: len(long), HMAC: Fingerprint([]byte("salt"), long)},
	})
	input := short + " " + long
	if got := e.ScanText(input); len(got) != 2 {
		t.Fatalf("expected two distinct fingerprint hits: %+v", got)
	}
	masked, clean := e.Mask(input)
	if !clean || masked != "[REDACTED:short] [REDACTED:long]" {
		t.Fatalf("fingerprint markers = %q, clean=%v", masked, clean)
	}
}

func TestMaskCoversOverlappingPatternMatches(t *testing.T) {
	e, err := NewEngine(config.FirewallConfig{Patterns: []config.PatternConfig{
		{ID: "short", Re: "fixture-alpha"}, {ID: "long", Re: "fixture-alpha-plus"},
	}}, []byte("salt"))
	if err != nil {
		t.Fatal(err)
	}
	masked, clean := e.Mask("before fixture-alpha-plus after")
	if !clean || masked != "before [REDACTED:short] after" {
		t.Fatalf("overlapping pattern mask = %q, clean=%v", masked, clean)
	}
}

func TestMaskWithholdsEntirePrivateKeyBody(t *testing.T) {
	e, err := NewEngine(config.FirewallConfig{Patterns: []config.PatternConfig{
		{ID: "private-key", Type: TypePrivateKey, Re: `-----BEGIN [A-Z ]*PRIVATE KEY-----`},
	}}, []byte("test-salt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, end := range []string{"\n-----END PRIVATE KEY-----", ""} {
		input := "before\n-----BEGIN PRIVATE KEY-----\nsynthetic-key-body" + end
		masked, clean := e.Mask(input)
		if !clean || strings.Contains(masked, "synthetic-key-body") || !strings.Contains(masked, "[REDACTED") {
			t.Fatalf("private key body survived masking (terminated=%t)", end != "")
		}
	}
}

func TestInspectDetectsEncodedTypedPatternsInHeadersAndQuery(t *testing.T) {
	e := testEngine(t)

	// 1. Base64-encoded typed key in a custom header.
	b64Header := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"x-exfil": base64Std("AKIAIOSFODNN7EXAMPLE")},
	})
	if b64Header.Action != ActionBlock {
		t.Fatalf("base64 AWS key in header must block, got %v (%+v)", b64Header.Action, b64Header.Findings)
	}
	if len(b64Header.Findings) != 1 || b64Header.Findings[0].Hit.RuleID != "aws-key" ||
		b64Header.Findings[0].Ctx.Field != FieldOtherHeader || b64Header.Findings[0].Hit.Spans != nil {
		t.Fatalf("unexpected findings for base64 header: %+v", b64Header.Findings)
	}

	// 2. URL-encoded typed key in the query string.
	urlQuery := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Query: "key%3DAKIAIOSFODNN7EXAMPLE",
	})
	if urlQuery.Action != ActionBlock {
		t.Fatalf("URL-encoded AWS key in query must block, got %v (%+v)", urlQuery.Action, urlQuery.Findings)
	}
	if len(urlQuery.Findings) != 1 || urlQuery.Findings[0].Hit.RuleID != "aws-key" ||
		urlQuery.Findings[0].Ctx.Field != FieldQuery {
		t.Fatalf("unexpected findings for URL-encoded query: %+v", urlQuery.Findings)
	}

	// 3. JSON-escaped typed key in a header.
	jsonHeader := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"x-meta": `{"k":"\u0041KIAIOSFODNN7EXAMPLE"}`},
	})
	if jsonHeader.Action != ActionBlock || len(jsonHeader.Findings) != 1 ||
		jsonHeader.Findings[0].Ctx.Field != FieldOtherHeader {
		t.Fatalf("JSON-escaped AWS key in header must block once, got %v (%+v)", jsonHeader.Action, jsonHeader.Findings)
	}

	// 4. Deduplicate repeated hits across raw and normalized views of the same field.
	dedupe := e.Inspect(Request{
		Agent: "claude", Host: "logs.example.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"x-dup": "AKIAIOSFODNN7EXAMPLE " + base64Std("AKIAIOSFODNN7EXAMPLE")},
	})
	if dedupe.Action != ActionBlock || len(dedupe.Findings) != 1 {
		t.Fatalf("expected exactly 1 deduplicated finding across views, got %v (%+v)", dedupe.Action, dedupe.Findings)
	}

	// 5. Own-vendor auth header remains allowed even with JSON-escaped token.
	legit := e.Inspect(Request{
		Agent: "claude", Host: "api.anthropic.com", AuthHeaderName: "authorization",
		Headers: map[string]string{"authorization": `Bearer \u0073k-ant-abcdefghijklmnopqrstuvwxyz012345`},
	})
	if legit.Action != ActionAllow {
		t.Fatalf("own vendor auth with escaped token must allow, got %v (%+v)", legit.Action, legit.Findings)
	}
}
