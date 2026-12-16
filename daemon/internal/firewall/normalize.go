package firewall

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

const maxNormalizedBytes = 1 << 20 // 1 MiB per view

var (
	base64Chunk = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	// byteList is at least eight comma-separated byte values, decimal or 0x:
	// a file's bytes written into source code or a request.
	byteList = regexp.MustCompile(`(?:(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})\s*,\s*){7,}(?:0[xX][0-9a-fA-F]{1,2}|[0-9]{1,3})`)
	hexRun   = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
)

// base64Encodings: standard, unpadded, URL-safe and unpadded URL-safe.
var base64Encodings = []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}

// Normalize returns text views of data in which an embedded secret may become
// visible: the raw bytes, a URL-decoded view, a JSON-unescaped view, base64
// segments decoded (any of the four alphabets and paddings), byte lists and
// hex runs decoded, and a gzip-inflated view. Decoding is one level deep and
// each view is capped at maxNormalizedBytes.
func Normalize(data []byte) []string {
	if len(data) > maxNormalizedBytes {
		data = data[:maxNormalizedBytes]
	}
	raw := string(data)
	views := []string{raw}

	if strings.ContainsAny(raw, "%+") {
		if dec, err := url.QueryUnescape(raw); err == nil && dec != raw {
			views = append(views, capView(dec))
		}
	}
	if strings.ContainsRune(raw, '\\') {
		unq, ok := unescapeJSON(raw)
		if ok && unq != raw {
			views = append(views, capView(unq))
		}
		// Keep the preexisting Go string-literal view for input copied from source code.
		if legacy, err := strconv.Unquote(`"` + strings.ReplaceAll(raw, `"`, `\"`) + `"`); err == nil && legacy != raw && legacy != unq {
			views = append(views, capView(legacy))
		}
	}
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		if gz, err := gzip.NewReader(bytes.NewReader(data)); err == nil {
			out, err := io.ReadAll(io.LimitReader(gz, maxNormalizedBytes))
			_ = gz.Close()
			if err == nil && len(out) > 0 {
				views = append(views, string(out))
			}
		}
	}
	if len(raw) >= 16 {
		for _, chunk := range base64Chunk.FindAllString(raw, -1) {
			for _, enc := range base64Encodings {
				if dec, err := enc.DecodeString(chunk); err == nil && len(dec) > 0 {
					views = append(views, capView(string(dec)))
					break
				}
			}
		}
	}
	if len(raw) >= 15 && strings.Count(raw, ",") >= 7 {
		for _, list := range byteList.FindAllString(raw, -1) {
			if dec, ok := decodeByteList(list); ok {
				views = append(views, capView(dec))
			}
		}
	}
	if len(raw) >= 32 {
		for _, run := range hexRun.FindAllString(raw, -1) {
			// An odd run may carry one stray hex character on either end.
			offsets := []int{0}
			if len(run)%2 == 1 {
				offsets = append(offsets, 1)
			}
			for _, off := range offsets {
				r := run[off:]
				if dec, err := hex.DecodeString(r[:len(r)&^1]); err == nil {
					views = append(views, capView(string(dec)))
				}
			}
		}
	}
	return views
}

// decodeByteList turns "65, 0x4b, …" into the bytes it spells; a value over
// 255 means the list is not bytes.
func decodeByteList(list string) (string, bool) {
	parts := strings.Split(list, ",")
	out := make([]byte, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		base := 10
		if len(p) > 2 && (p[:2] == "0x" || p[:2] == "0X") {
			p, base = p[2:], 16
		}
		v, err := strconv.ParseUint(p, base, 8)
		if err != nil {
			return "", false
		}
		out = append(out, byte(v))
	}
	return string(out), true
}

func capView(s string) string {
	if len(s) > maxNormalizedBytes {
		return s[:maxNormalizedBytes]
	}
	return s
}

// unescapeJSON decodes standard JSON escape sequences (\uXXXX including UTF-16
// surrogate pairs, \", \\, \/, \b, \f, \n, \r, \t) and \xHH byte escapes
// without rejecting literal newlines or unrecognized escapes.
func unescapeJSON(raw string) (string, bool) {
	if !strings.ContainsRune(raw, '\\') {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(raw))
	changed := false
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		esc := raw[i+1]
		switch esc {
		case '"', '\\', '/':
			b.WriteByte(esc)
			i++
			changed = true
		case 'b':
			b.WriteByte('\b')
			i++
			changed = true
		case 'f':
			b.WriteByte('\f')
			i++
			changed = true
		case 'n':
			b.WriteByte('\n')
			i++
			changed = true
		case 'r':
			b.WriteByte('\r')
			i++
			changed = true
		case 't':
			b.WriteByte('\t')
			i++
			changed = true
		case 'x':
			if i+4 <= len(raw) {
				if v, ok := parseHex(raw[i+2 : i+4]); ok {
					b.WriteByte(byte(v))
					i += 3
					changed = true
					continue
				}
			}
			b.WriteByte(raw[i])
		case 'u':
			if i+6 <= len(raw) {
				if r1, ok := parseHex(raw[i+2 : i+6]); ok {
					r := rune(r1)
					if utf16.IsSurrogate(r) && i+12 <= len(raw) && raw[i+6] == '\\' && raw[i+7] == 'u' {
						if r2, ok2 := parseHex(raw[i+8 : i+12]); ok2 {
							decoded := utf16.DecodeRune(r, rune(r2))
							if decoded != '\uFFFD' {
								b.WriteRune(decoded)
								i += 11
								changed = true
								continue
							}
						}
					}
					b.WriteRune(r)
					i += 5
					changed = true
					continue
				}
			}
			// Incomplete or malformed \u escape: preserve verbatim and continue.
			b.WriteByte(raw[i])
		default:
			// Unknown escape sequence: preserve verbatim without aborting.
			b.WriteByte(raw[i])
		}
	}
	if !changed {
		return "", false
	}
	return b.String(), true
}

func parseHex(s string) (uint32, bool) {
	if len(s) == 0 || len(s) > 8 {
		return 0, false
	}
	var v uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		var nib uint32
		switch {
		case c >= '0' && c <= '9':
			nib = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint32(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			nib = uint32(c - 'A' + 10)
		default:
			return 0, false
		}
		v = (v << 4) | nib
	}
	return v, true
}
