// Package mirrorchain seals and verifies SHA-256 hash-chained JSONL records
// written by the forensic flag mirror.
package mirrorchain

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// Genesis is the prev_sha256 value assigned to the first entry of a chain.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

const maxMirrorLineBytes = 16 << 20 // 16 MiB scanner cap

// Result summarizes the verification outcome for one JSONL mirror file.
type Result struct {
	Path       string `json:"path"`
	Entries    int    `json:"entries"`
	HeadSHA256 string `json:"head_sha256,omitempty"`
	Valid      bool   `json:"valid"`
	FailedLine int    `json:"failed_line,omitempty"`
	Error      string `json:"error,omitempty"`
}

// HashBytes returns the lowercase hex SHA-256 digest of b.
func HashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// SealLine embeds prev_sha256 and entry_sha256 into a serialized JSON object
// payload and returns the complete JSONL line plus its SHA-256 digest.
func SealLine(payloadJSON []byte, prevSHA256 string) (line []byte, lineHash string, err error) {
	if !isHexSHA256(prevSHA256) {
		return nil, "", errors.New("invalid prev_sha256")
	}
	trimmed := bytes.TrimSpace(payloadJSON)
	if len(trimmed) >= maxMirrorLineBytes {
		return nil, "", errors.New("mirror entry exceeds line limit")
	}
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' || !json.Valid(trimmed) {
		return nil, "", errors.New("payload must be a valid JSON object")
	}

	fields := bytes.TrimSpace(trimmed[1 : len(trimmed)-1])
	prevField := fmt.Sprintf(`"prev_sha256":%q`, prevSHA256)
	var withPrevBuf bytes.Buffer
	withPrevBuf.WriteByte('{')
	withPrevBuf.Write(fields)
	if len(fields) > 0 {
		withPrevBuf.WriteByte(',')
	}
	withPrevBuf.WriteString(prevField)
	withPrevBuf.WriteByte('}')
	withPrev := withPrevBuf.Bytes()
	if len(withPrev) >= maxMirrorLineBytes {
		return nil, "", errors.New("mirror entry exceeds line limit")
	}

	entryHash := HashBytes(withPrev)
	entryField := fmt.Sprintf(`,"entry_sha256":%q}`, entryHash)
	var lineBuf bytes.Buffer
	lineBuf.Write(withPrev[:len(withPrev)-1])
	lineBuf.WriteString(entryField)
	line = lineBuf.Bytes()
	if len(line) >= maxMirrorLineBytes {
		return nil, "", errors.New("mirror entry exceeds line limit")
	}

	return line, HashBytes(line), nil
}

// VerifyFile checks every line's prev_sha256 linkage and entry_sha256 digest
// in order from Genesis through the end of path.
func VerifyFile(path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{Path: path, Error: err.Error()}, err
	}
	defer f.Close()

	return Verify(f, path)
}

// Verify checks a mirror from its first byte using the same rules as VerifyFile.
func Verify(r io.Reader, path string) (Result, error) {
	fail := func(lineNum int, msg string) (Result, error) {
		return Result{
			Path:       path,
			FailedLine: lineNum,
			Error:      msg,
		}, errors.New(msg)
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64<<10), maxMirrorLineBytes)
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if end := bytes.IndexByte(data, '\n'); end >= 0 {
			return end + 1, data[:end+1], nil
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})

	expectedPrev := Genesis
	entries := 0
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		record := scanner.Bytes()
		if record[len(record)-1] != '\n' {
			if err := scanner.Err(); err != nil {
				return Result{Path: path, Error: err.Error()}, err
			}
			return fail(lineNum, "unterminated JSONL record")
		}
		line := record[:len(record)-1]
		if len(line) == 0 {
			return fail(lineNum, "empty line in hash chain")
		}
		if len(line) < 2 || line[0] != '{' || line[len(line)-1] != '}' || !json.Valid(line) {
			return fail(lineNum, "malformed JSON object")
		}
		var meta struct {
			PrevSHA256  string `json:"prev_sha256"`
			EntrySHA256 string `json:"entry_sha256"`
		}
		if err := json.Unmarshal(line, &meta); err != nil {
			return fail(lineNum, fmt.Sprintf("decode chain metadata: %v", err))
		}
		if !isHexSHA256(meta.PrevSHA256) || meta.PrevSHA256 != expectedPrev {
			return fail(lineNum, "prev_sha256 mismatch")
		}
		if !isHexSHA256(meta.EntrySHA256) {
			return fail(lineNum, "invalid entry_sha256")
		}
		suffix := fmt.Sprintf(`,"entry_sha256":%q}`, meta.EntrySHA256)
		if !bytes.HasSuffix(line, []byte(suffix)) {
			return fail(lineNum, "entry_sha256 mismatch")
		}
		withPrev := make([]byte, 0, len(line)-len(suffix)+1)
		withPrev = append(withPrev, line[:len(line)-len(suffix)]...)
		withPrev = append(withPrev, '}')
		if !json.Valid(withPrev) || HashBytes(withPrev) != meta.EntrySHA256 {
			return fail(lineNum, "entry_sha256 mismatch")
		}

		expectedPrev = HashBytes(line)
		entries++
	}
	if err := scanner.Err(); err != nil {
		return Result{Path: path, Error: err.Error()}, err
	}
	return Result{
		Path:       path,
		Entries:    entries,
		HeadSHA256: expectedPrev,
		Valid:      true,
	}, nil
}
