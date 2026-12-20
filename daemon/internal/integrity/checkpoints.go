package integrity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"regexp"
	"syscall"
	"time"
)

func recordID(session, worktree string) string {
	return digest(session + "\x00" + worktree)
}

func archivePolicy(path, worktree string) (Policy, error) {
	ps, err := policies(path)
	if err != nil {
		return Policy{}, err
	}
	for _, p := range ps {
		if p.Worktree == worktree && p.Archive != "" && !p.Observe {
			return p, nil
		}
	}
	return Policy{}, errors.New("worktree requires a signed policy with receipt_archive")
}

// Retain copies only the validated suffix. It never repairs, replaces or
// truncates the archive. Run under the archive owner's identity.
func Retain(path, worktree string) error {
	p, err := archivePolicy(path, worktree)
	if err != nil {
		return err
	}
	src, err := os.OpenFile(p.Journal, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	from, err := src.Stat()
	if err != nil || !from.Mode().IsRegular() {
		return invalid
	}
	if err = syscall.Flock(int(src.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(src, 4<<20+1))
	if err != nil || len(data) == 0 || int64(len(data)) != from.Size() || len(data) > 4<<20 || data[len(data)-1] != '\n' {
		return invalid
	}
	if _, _, err = validateJournal(p, "", time.Now().UTC(), data); err != nil {
		return err
	}

	dst, err := os.OpenFile(p.Archive, os.O_CREATE|os.O_RDWR|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return err
	}
	defer dst.Close()
	if err = syscall.Flock(int(dst.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	to, err := dst.Stat()
	if err != nil || !to.Mode().IsRegular() || os.SameFile(from, to) || to.Size() > int64(len(data)) {
		return invalid
	}
	old, err := io.ReadAll(io.LimitReader(dst, int64(len(data))+1))
	if err != nil || int64(len(old)) != to.Size() || !bytes.HasPrefix(data, old) || len(old) > 0 && old[len(old)-1] != '\n' {
		return invalid
	}
	if len(old) < len(data) {
		if _, err = dst.Write(data[len(old):]); err != nil {
			return err
		}
	}
	return dst.Sync()
}

var errArchive = errors.New("receipt archive unavailable or out of sync")

// Equal bytes bind the separately stored copy to every signature and
// predecessor already checked by validateJournal, including the latest tip.
func archiveMatches(p Policy, validated []byte) bool {
	j, err := os.Lstat(p.Journal)
	if err != nil {
		return false
	}
	a, err := os.Lstat(p.Archive)
	if err != nil || os.SameFile(j, a) || !a.Mode().IsRegular() || !j.Mode().IsRegular() {
		return false
	}
	data, err := readBounded(p.Archive)
	if err != nil || len(data) == 0 || data[len(data)-1] != '\n' {
		return false
	}
	return bytes.Equal(data, validated)
}

// Handoff contains no transcript, paths or individual test identifiers.
type Handoff struct {
	ID         string    `json:"id"`
	Revision   int       `json:"revision"`
	Candidate  string    `json:"candidate"`
	Checkpoint string    `json:"checkpoint"`
	Expires    time.Time `json:"expires_at"`
	Assurance  string    `json:"assurance"`
}

// VerifyCurrent is used only on a fresh authorized outcomes read. The caller
// supplies the expected session, policy, revision floor and exact commit.
func VerifyCurrent(body []byte, path, worktree, session, head string, minimum int) (Handoff, error) {
	var response struct {
		Session    string          `json:"session_id"`
		Observed   time.Time       `json:"observed_at"`
		Projection json.RawMessage `json:"project_integrity"`
	}
	if json.Unmarshal(body, &response) != nil || response.Session != session || !ValidSession(session) || minimum < 1 || !commitID.MatchString(head) {
		return Handoff{}, invalid
	}
	now := time.Now().UTC()
	if response.Observed.After(now) || now.Sub(response.Observed) > time.Minute {
		return Handoff{}, errors.New("stale session response")
	}
	var projection Projection
	if strict(response.Projection, &projection) != nil || projection.Version != 1 || projection.Partial || len(projection.Records) != 1 {
		return Handoff{}, errors.New("session evidence incomplete")
	}
	// Reject missing fields whose zero values could otherwise look safe,
	// including partial=false and clean workspace counts.
	canonical, err := json.Marshal(projection)
	if err != nil || !sameJSON(response.Projection, canonical) {
		return Handoff{}, invalid
	}
	p, err := archivePolicy(path, worktree)
	if err != nil {
		return Handoff{}, err
	}
	r := projection.Records[0]
	if r.ID != recordID(session, worktree) || r.Worktree != worktree || r.Project != p.Project || r.Policy != p.ID ||
		r.Revision < minimum || r.Observed.IsZero() || r.Observed.After(response.Observed) || !commitID.MatchString(r.Base) ||
		r.Candidate != (Candidate{"commit", head}) || r.Decision != "verified" || r.Assurance != "archived_receipts" ||
		r.Staged != 0 || r.Unstaged != 0 || r.Untracked != 0 || len(r.Signals) > 0 || r.Hosted != nil ||
		r.Reasons == nil || len(r.Reasons) > 0 || r.Gaps == nil || len(r.Gaps) > 0 || len(r.Checks) != len(p.Required) {
		return Handoff{}, errors.New("current session does not verify this handoff")
	}
	runs, tip, err := receipts(p, "", now)
	if err != nil || tip == "" || tip != r.Checkpoint {
		return Handoff{}, errors.New("independent receipt checkpoint unavailable or different")
	}
	result := Handoff{ID: r.ID, Revision: r.Revision, Candidate: head, Checkpoint: tip, Assurance: r.Assurance}
	for i, q := range p.Required {
		want, reason := check(q, head, runs, now, nil)
		got := r.Checks[i]
		// Transcript classification isn't part of the signed test result.
		switch got.Claim {
		case "absent", "supported", "unclear":
			got.Claim = "absent"
		default:
			return Handoff{}, invalid
		}
		if reason != "" || want.Expires == nil || !reflect.DeepEqual(got, want) {
			return Handoff{}, errors.New("signed check differs or is no longer current")
		}
		if result.Expires.IsZero() || want.Expires.Before(result.Expires) {
			result.Expires = *want.Expires
		}
	}
	if !result.Expires.After(time.Now()) {
		return Handoff{}, invalid
	}
	return result, nil
}

func sameJSON(a, b []byte) bool {
	var x, y any
	da, db := json.NewDecoder(bytes.NewReader(a)), json.NewDecoder(bytes.NewReader(b))
	da.UseNumber()
	db.UseNumber()
	return da.Decode(&x) == nil && db.Decode(&y) == nil && reflect.DeepEqual(x, y)
}

// ValidNotice is shared by the publisher, collector and receiver. Keep
// opaque session references separate from filenames and request paths.
func ValidNotice(n Notice) bool {
	return len(n.ID) == 64 && commitID.MatchString(n.ID) && n.Revision > 0 && ValidSession(n.Session)
}

var sessionRef = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.:@-]{0,255}$`)

func ValidSession(id string) bool { return sessionRef.MatchString(id) }

func NormalizeNotice(payload []byte) ([]byte, error) {
	var n Notice
	if len(payload) > 1024 || strict(payload, &n) != nil || !ValidNotice(n) {
		return nil, invalid
	}
	return json.Marshal(n)
}
