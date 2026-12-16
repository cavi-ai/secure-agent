package firewall

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
)

func containsView(views []string, needle string) bool {
	for _, v := range views {
		if strings.Contains(v, needle) {
			return true
		}
	}
	return false
}

func TestNormalizeRawAlwaysPresent(t *testing.T) {
	if !containsView(Normalize([]byte("AKIAIOSFODNN7EXAMPLE")), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("raw view must always be present")
	}
}

func TestNormalizeBase64(t *testing.T) {
	secret := "AKIAIOSFODNN7EXAMPLE"
	enc := base64.StdEncoding.EncodeToString([]byte(secret))
	if !containsView(Normalize([]byte(enc)), secret) {
		t.Fatal("base64-encoded secret should be revealed by Normalize")
	}
}

func TestNormalizeURLEncoded(t *testing.T) {
	if !containsView(Normalize([]byte("key%3DAKIAIOSFODNN7EXAMPLE")), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("url-encoded secret should be revealed")
	}
}

func TestNormalizeMultilineJSONUnicodeEscape(t *testing.T) {
	payload := "{\n\t\"url\": \"https:\\/\\/example.com\\/upload\",\n\t\"key\": \"\\u0041KIAIOSFODNN7EXAMPLE\"\n}"
	views := Normalize([]byte(payload))
	if !containsView(views, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("multiline JSON unicode escape should be decoded, got views=%q", views)
	}
	if !containsView(views, "https://example.com/upload") {
		t.Fatalf("JSON escaped slashes should be decoded, got views=%q", views)
	}
}

func TestNormalizeJSONSurrogatePairAndMixedEscapes(t *testing.T) {
	payload := "{\n  \"emoji\": \"\\uD83D\\uDD11\",\n  \"bad\": \"\\uZZZZ\\q\",\n  \"token\": \"\\u0073k-ant-abcdefghijklmnopqrstuvwxyz012345\"\n}"
	views := Normalize([]byte(payload))
	if !containsView(views, "\U0001F511") {
		t.Fatalf("UTF-16 surrogate pair should decode to key rune, got views=%q", views)
	}
	if !containsView(views, "sk-ant-abcdefghijklmnopqrstuvwxyz012345") {
		t.Fatalf("unicode escape after malformed/unknown escape should still decode, got views=%q", views)
	}
}

func TestNormalizeNoBackslashSkipsJSONView(t *testing.T) {
	views := Normalize([]byte("plain text without encodings"))
	if len(views) != 1 {
		t.Fatalf("expected only raw view when no backslash or encoding is present, got %d views: %q", len(views), views)
	}
}

func TestNormalizePreservesGoStringLiterals(t *testing.T) {
	const message = "sample 🌱"
	quoted := strconv.QuoteToASCII(message)
	if !containsView(Normalize([]byte(quoted[1:len(quoted)-1])), message) {
		t.Fatal("Go string literal contents should be decoded")
	}
}

func TestNormalizeGzip(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write([]byte("AKIAIOSFODNN7EXAMPLE")); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	views := Normalize(buf.Bytes())
	if !containsView(views, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("gzip-compressed secret should be revealed, got views=%q", views)
	}

	malformed := []byte{0x1f, 0x8b, 0x00}
	badViews := Normalize(malformed)
	if len(badViews) != 1 || badViews[0] != string(malformed) {
		t.Fatalf("malformed gzip magic bytes should fall back to raw view only, got %q", badViews)
	}
}

func TestNormalizeFastPaths(t *testing.T) {
	if views := Normalize([]byte("keep-alive")); len(views) != 1 || views[0] != "keep-alive" {
		t.Fatalf("short plain payload should return [raw], got %q", views)
	}
	if views := Normalize([]byte("foo+bar")); !containsView(views, "foo bar") {
		t.Fatalf("URL '+' payload should decode, got %q", views)
	}
	if views := Normalize([]byte("key%3Dval")); !containsView(views, "key=val") {
		t.Fatalf("URL percent payload should decode, got %q", views)
	}
	if views := Normalize([]byte("65,75,73,65,73,79,83,70")); !containsView(views, "AKIAIOSF") {
		t.Fatalf("minimum-length byte list should decode, got %q", views)
	}
	hexPayload := hex.EncodeToString([]byte("AKIAIOSFODNN7EXA"))
	if views := Normalize([]byte(hexPayload)); !containsView(views, "AKIAIOSFODNN7EXA") {
		t.Fatalf("32-char hex run should decode, got %q", views)
	}
}

func BenchmarkNormalizePlain(b *testing.B) {
	payload := []byte("application/json; charset=utf-8; keep-alive")
	b.ReportAllocs()
	for b.Loop() {
		_ = Normalize(payload)
	}
}

func BenchmarkNormalizeGzip(b *testing.B) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte("AKIAIOSFODNN7EXAMPLE"))
	_ = gz.Close()
	payload := buf.Bytes()
	b.ReportAllocs()
	for b.Loop() {
		_ = Normalize(payload)
	}
}
