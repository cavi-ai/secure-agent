package integrity

import (
	"crypto/ed25519"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"
)

// AppendReceipt is for the isolated CI producer only. Its inputs must come
// from the trusted test controller. No key is configured in the agent daemon.
func AppendReceipt(path string, input []byte, key ed25519.PrivateKey) error {
	var r Receipt
	if len(key) != ed25519.PrivateKeySize || strict(input, &r) != nil || r.Previous != "" ||
		!label.MatchString(r.Project) || !label.MatchString(r.Policy) || !label.MatchString(r.Definition) || !label.MatchString(r.Environment) {
		return invalid
	}
	switch r.Conclusion {
	case "passed", "failed", "incomplete":
	default:
		return invalid
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return invalid
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(f, 4<<20+1))
	if err != nil || len(data) > 4<<20 {
		return invalid
	}
	p := Policy{Project: r.Project, ID: r.Policy, PublicKey: key.Public().(ed25519.PublicKey)}
	now := time.Now().UTC()
	if len(data) > 0 {
		if data[len(data)-1] != '\n' {
			return invalid
		}
		_, r.Previous, err = validateJournal(p, "", now, data)
		if err != nil {
			return err
		}
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line, err := json.Marshal(signed{body, ed25519.Sign(key, body)})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if len(data)+len(line) > 4<<20 {
		return invalid
	}
	if _, _, err = validateJournal(p, r.Previous, now, append(data, line...)); err != nil {
		return err
	}
	if _, err = f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}
