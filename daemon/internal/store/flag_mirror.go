package store

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
	"github.com/cavi-ai/secure-agent/internal/mirrorchain"
)

// SQLite is the source of truth; the forensic mirror retains the active file
// and one previous file, rotating before an append when the cap is reached.
// Segments that cannot continue a verified chain are archived separately.
const defaultFlagMirrorRotateBytes int64 = 8 << 20

// flagMirror owns the JSONL file lifecycle. Store serializes all access with
// its existing mutex and reports failures through its write-health tracker.
type flagMirror struct {
	path        string
	file        *os.File
	rotateBytes int64
	lastHash    string
}

// Return the mirror even if opening fails, so the next flag can retry once.
func openFlagMirror(path string) (*flagMirror, error) {
	m := &flagMirror{
		path:        path,
		rotateBytes: defaultFlagMirrorRotateBytes,
		lastHash:    mirrorchain.Genesis,
	}
	err := m.open()
	return m, err
}

func (m *flagMirror) open() error {
	f, err := os.OpenFile(m.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	result, err := mirrorchain.Verify(f, m.path)
	if err == nil {
		m.file = f
		m.lastHash = result.HeadSHA256
		return nil
	}
	_ = f.Close()
	if result.FailedLine == 0 {
		// A read failure does not establish that the file has invalid contents.
		return err
	}

	// Preserve existing unsealed records and incomplete writes byte for byte.
	// Use a separate name so normal rotation cannot overwrite that evidence.
	archive, err := os.CreateTemp(filepath.Dir(m.path), filepath.Base(m.path)+".unverified-*")
	if err != nil {
		return err
	}
	archivePath := archive.Name()
	if err := archive.Close(); err != nil {
		_ = os.Remove(archivePath)
		return err
	}
	if err := os.Rename(m.path, archivePath); err != nil {
		_ = os.Remove(archivePath)
		return err
	}
	f, err = os.OpenFile(m.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	m.file = f
	m.lastHash = mirrorchain.Genesis
	return nil
}

func (m *flagMirror) append(fl model.Flag) error {
	if m.file == nil {
		if err := m.open(); err != nil {
			return err
		}
	}
	if err := m.rotate(); err != nil {
		m.close()
		return err
	}
	data, err := json.Marshal(fl)
	if err != nil {
		return err
	}
	line, lineHash, err := mirrorchain.SealLine(data, m.lastHash)
	if err != nil {
		return err
	}
	if _, err = m.file.Write(append(line, '\n')); err != nil {
		m.close() // retry opening on the next flag, never in a loop
		return err
	}
	m.lastHash = lineHash
	return nil
}

func (m *flagMirror) rotate() error {
	if m.file == nil || m.rotateBytes <= 0 {
		return nil
	}
	st, err := m.file.Stat()
	if err != nil {
		return err
	}
	if st.Size() < m.rotateBytes {
		return nil
	}
	m.close()
	rotated := m.path + ".1"
	// Rename replaces the archive on success. Deleting it first would lose
	// preserved evidence even when the active path cannot be renamed.
	if err := os.Rename(m.path, rotated); err != nil {
		return err
	}
	m.lastHash = mirrorchain.Genesis
	return m.open()
}

func (m *flagMirror) close() {
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
}

// VerifyFlagMirror validates the prev_sha256 and entry_sha256 hash chain of a
// forensic flag mirror JSONL file.
func VerifyFlagMirror(path string) (mirrorchain.Result, error) {
	return mirrorchain.VerifyFile(path)
}
