package firewall

import (
	"encoding/base64"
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
