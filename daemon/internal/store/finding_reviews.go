package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/model"
)

const maxFindingReviews = 10000

// Promotion preserves source links; colliding contexts stay isolated rather
// than inheriting decisions. Earlier receipts cannot close the new revision.
func rekeyFindingReviewsTx(tx *sql.Tx, oldID, newID string) error {
	rows, err := tx.Query(`SELECT id,state,record_json FROM finding_reviews WHERE session_id=?`, oldID)
	if err != nil {
		return err
	}
	var records []model.ReviewRecord
	for rows.Next() {
		var r model.ReviewRecord
		if r, err = reviewFromRow(rows); err != nil {
			break
		}
		records = append(records, r)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	for _, r := range records {
		r.Context.SessionID = newID
		reliable, err := reliableReviewSession(tx, newID)
		if err != nil {
			return err
		}
		if reliable && r.Context.Rule == "sensitive-read-then-connect" && len(r.Context.Readers) > 0 && len(r.Context.Resources) > 0 && len(r.Context.Destinations) > 0 {
			r.Context.Attribution = "stored-session"
			r.Context.SourceID = ""
		}
		var collision string
		err = tx.QueryRow(`SELECT id FROM finding_reviews WHERE context_key=? AND id!=?`, r.Context.Key(), r.ID).Scan(&collision)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if collision != "" {
			r.Context.Attribution = "promoted-source"
			r.Context.SourceID = r.ID
		}
		r.Revision++
		r.ReviewState = "unreviewed"
		r.Assessment.ReviewState = r.ReviewState
		if err = saveReview(tx, r); err != nil {
			return err
		}
		sources, e := reviewSourcesTx(tx, r.ID)
		if e != nil {
			return e
		}
		for _, v := range sources {
			if _, e = tx.Exec(`UPDATE finding_review_members SET source_key=? WHERE flag_id=?`, model.ReviewEvidenceKey(v.flag, model.AssessFinding(v.flag)), v.flag.ID); e != nil {
				return e
			}
		}
	}
	return nil
}

var (
	ErrReviewConflict = errors.New("review evidence changed")
	ErrReviewCapacity = errors.New("review storage capacity reached")
	ErrReviewMissing  = errors.New("review unavailable")
)

const findingReviewsSchema = `
CREATE TABLE IF NOT EXISTS finding_reviews (
 id TEXT PRIMARY KEY, context_key TEXT UNIQUE NOT NULL, session_id TEXT NOT NULL,
 record_json TEXT NOT NULL, state TEXT NOT NULL, last_seen TEXT NOT NULL, closed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_state ON finding_reviews(state,last_seen,id);
CREATE INDEX IF NOT EXISTS idx_finding_reviews_session ON finding_reviews(session_id);
CREATE TABLE IF NOT EXISTS finding_review_members (
 flag_id TEXT PRIMARY KEY, review_id TEXT NOT NULL, count INTEGER NOT NULL, last_seen TEXT NOT NULL, source_key TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_finding_review_members_review ON finding_review_members(review_id,last_seen);
CREATE TABLE IF NOT EXISTS finding_review_actions (
 review_id TEXT NOT NULL, revision INTEGER NOT NULL, action TEXT NOT NULL, at TEXT NOT NULL,
 PRIMARY KEY(review_id,revision,action)
);`

// ObserveFindingReview is a best-effort read-model write. Its failure never
// rolls back detector evidence, and is independently visible in write health.
func (s *Store) ObserveFindingReview(f model.Flag, a model.FindingAssessment) (r model.ReviewRecord, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err = s.observeFindingReviewLocked(f, a)
	s.noteWrite("finding reviews", err)
	return
}

func reliableReviewSession(tx *sql.Tx, id string) (bool, error) {
	var confidence, started string
	err := tx.QueryRow(`SELECT COALESCE(confidence,''),COALESCE(root_started_at,'') FROM sessions WHERE id=?`, id).Scan(&confidence, &started)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return id != "" && (confidence == model.ConfHook || confidence == model.ConfTranscript || (confidence == model.ConfProcessTree && started != "")), err
}

// Review identity and workflow state must agree with the indexed row before
// its payload can drive coverage, a decision or a session promotion.
func reviewFromRow(row interface{ Scan(...any) error }) (model.ReviewRecord, error) {
	var id, state, raw string
	if err := row.Scan(&id, &state, &raw); err != nil {
		return model.ReviewRecord{}, err
	}
	var r model.ReviewRecord
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		return model.ReviewRecord{}, err
	}
	if id == "" || r.ID != id || r.Revision < 1 {
		return model.ReviewRecord{}, fmt.Errorf("invalid finding review identity or revision")
	}
	switch state {
	case "unreviewed", "reviewed", "closed_reported":
	default:
		return model.ReviewRecord{}, fmt.Errorf("invalid finding review state")
	}
	if r.ReviewState != state {
		return model.ReviewRecord{}, fmt.Errorf("finding review state mismatch")
	}
	r.Assessment.DetectorSeverity = r.Severity
	return r, nil
}

func saveReview(tx *sql.Tx, r model.ReviewRecord) error {
	// Link lists and availability are derived from current source retention.
	r.SourceIDs = nil
	r.IncidentIDs = nil
	r.EvidenceAvailable = false
	r.EvidenceFlagAvailable = false
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	var closed any
	if r.ReviewState == "closed_reported" && r.Decision != nil {
		closed = r.Decision.At.UTC().Format(time.RFC3339Nano)
	}
	_, err = tx.Exec(`INSERT INTO finding_reviews(id,context_key,session_id,record_json,state,last_seen,closed_at) VALUES (?,?,?,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET context_key=excluded.context_key,session_id=excluded.session_id,record_json=excluded.record_json,state=excluded.state,last_seen=excluded.last_seen,closed_at=excluded.closed_at`, r.ID, r.Context.Key(), r.Context.SessionID, string(b), r.ReviewState, r.LastSeen.UTC().Format(time.RFC3339Nano), closed)
	return err
}

func (s *Store) observeFindingReviewLocked(f model.Flag, a model.FindingAssessment) (model.ReviewRecord, error) {
	records, err := s.observeFindingReviewsLocked([]reviewObservation{{f, a}})
	var r model.ReviewRecord
	if len(records) > 0 {
		r = records[0]
	}
	return r, err
}

// reviewObservation is one flag and its assessment to observe.
type reviewObservation struct {
	flag       model.Flag
	assessment model.FindingAssessment
}

// observeFindingReviewsLocked observes each flag, in order, in one
// transaction and returns their review records. Caller holds mu.
func (s *Store) observeFindingReviewsLocked(obs []reviewObservation) ([]model.ReviewRecord, error) {
	if s.reviewTxBegun != nil {
		s.reviewTxBegun()
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	records := make([]model.ReviewRecord, 0, len(obs))
	for _, o := range obs {
		r, err := observeReviewTx(tx, o.flag, o.assessment)
		records = append(records, r)
		if err != nil {
			return records, err
		}
	}
	if err = tx.Commit(); err != nil {
		return records, err
	}
	s.flagsChanged() // observeReviewTx may acknowledge the flag
	before := s.reviewWrites
	s.reviewWrites += uint64(len(obs))
	if before/100 != s.reviewWrites/100 {
		_, err = s.db.Exec(`DELETE FROM finding_review_members WHERE flag_id NOT IN (SELECT id FROM flags)`)
	}
	return records, err
}

func observeReviewTx(tx *sql.Tx, f model.Flag, a model.FindingAssessment) (r model.ReviewRecord, err error) {
	var exists int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM flags WHERE id=?`, f.ID).Scan(&exists); err != nil {
		return
	}
	if exists != 1 {
		return r, ErrReviewMissing
	}
	reliable, err := reliableReviewSession(tx, f.SessionID)
	if err != nil {
		return r, err
	}
	c := model.ContextForReview(f, reliable)
	id := c.Key()
	var priorID string
	var priorCount int
	err = tx.QueryRow(`SELECT review_id,count FROM finding_review_members WHERE flag_id=?`, f.ID).Scan(&priorID, &priorCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return r, err
	}
	// A flag keeps the attribution it was first reviewed under: its session
	// row may later be pruned or gain a start time.
	if priorID != "" {
		kept := model.ContextForReview(f, !reliable)
		var keptID string
		e := tx.QueryRow(`SELECT id FROM finding_reviews WHERE context_key=?`, kept.Key()).Scan(&keptID)
		if e != nil && !errors.Is(e, sql.ErrNoRows) {
			return r, e
		}
		if keptID == priorID {
			c, id = kept, kept.Key()
		}
	}
	// An existing source must never be silently moved into a different
	// decision context by an update. Identity promotion has its own transaction.
	r, err = reviewFromRow(tx.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE context_key=?`, id))
	if err == nil {
		id = r.ID
	}
	if priorID != "" && priorID != id {
		prior, e := reviewFromRow(tx.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, priorID))
		if e != nil {
			return r, e
		}
		expected := prior.Context
		expected.Attribution = c.Attribution
		expected.SourceID = c.SourceID
		if prior.Context.Attribution != "promoted-source" || expected.Key() != c.Key() {
			return r, ErrReviewConflict
		}
		r = prior
		id = priorID
		err = nil
	}
	fresh := errors.Is(err, sql.ErrNoRows)
	if err != nil && !fresh {
		return r, err
	}
	seen := f.TS
	if f.LastSeen != nil && f.LastSeen.After(seen) {
		seen = *f.LastSeen
	}
	if fresh {
		expired := `state='closed_reported' AND ` + timestampOrderExpr("closed_at") + `<?`
		cutoff := instantArg(time.Now().Add(-30 * 24 * time.Hour))
		if _, err = tx.Exec(`DELETE FROM finding_review_actions WHERE review_id IN (SELECT id FROM finding_reviews WHERE `+expired+`)`, cutoff); err != nil {
			return
		}
		if _, err = tx.Exec(`DELETE FROM finding_review_members WHERE review_id IN (SELECT id FROM finding_reviews WHERE `+expired+`)`, cutoff); err != nil {
			return
		}
		if _, err = tx.Exec(`DELETE FROM finding_reviews WHERE `+expired, cutoff); err != nil {
			return
		}
		var total int
		if err = tx.QueryRow(`SELECT COUNT(*) FROM finding_reviews`).Scan(&total); err != nil {
			return
		}
		if total >= maxFindingReviews {
			return r, ErrReviewCapacity
		}
		a.EvidenceBasis = slices.Clone(a.EvidenceBasis)
		slices.Sort(a.EvidenceBasis)
		a.Advice = nil
		r = model.ReviewRecord{ID: id, Revision: 1, Context: c, Agent: f.Agent, PID: f.PID, Severity: f.Severity, Assessment: a, ReviewState: "unreviewed", FirstSeen: f.TS, LastSeen: seen, LatestFlagID: f.ID, EvidenceFlagID: f.ID}
		if f.Acknowledged {
			r.ReviewState = "reviewed"
			r.ReviewedRevision = 1
		}
	} else {
		if !f.Acknowledged && r.Decision == nil && r.ReviewState == "reviewed" {
			r.ReviewState = "unreviewed"
		}
		merged := model.MergeFindingAssessment(r.Assessment, a)
		if merged.NextEvidence {
			r.EvidenceFlagID = f.ID
		}
		r.Assessment = merged.Assessment
		r.Severity = max(r.Severity, f.Severity)
		if merged.Changed {
			r.Revision++
			r.ReviewState = "unreviewed"
		}
		if f.TS.Before(r.FirstSeen) {
			r.FirstSeen = f.TS
		}
		if seen.After(r.LastSeen) {
			r.LastSeen = seen
			r.LatestFlagID = f.ID
		}
	}
	if _, err = tx.Exec(`INSERT INTO finding_review_members(flag_id,review_id,count,last_seen,source_key) VALUES (?,?,?,?,?)
 ON CONFLICT(flag_id) DO UPDATE SET count=MAX(count,excluded.count),last_seen=CASE WHEN `+timestampOrderExpr("last_seen")+`<`+timestampOrderExpr("excluded.last_seen")+` THEN excluded.last_seen ELSE last_seen END,source_key=excluded.source_key`, f.ID, id, 1+max(0, f.Repeats), seen.UTC().Format(time.RFC3339Nano), model.ReviewEvidenceKey(f, a)); err != nil {
		return
	}
	r.Count += max(0, 1+max(0, f.Repeats)-priorCount)
	r.Assessment.ReviewState = r.ReviewState
	if r.ReviewState != "unreviewed" {
		// Identical new observations inherit the review, not a permission.
		_, err = tx.Exec(`UPDATE flags SET acknowledged=COALESCE(NULLIF(acknowledged,''),?) WHERE id IN (SELECT flag_id FROM finding_review_members WHERE review_id=?)`, time.Now().UTC().Format(time.RFC3339Nano), id)
		if err != nil {
			return
		}
	}
	if err = saveReview(tx, r); err != nil {
		return
	}
	return r, nil
}

func (s *Store) GetFindingReview(id string) (r model.ReviewRecord, ok bool, err error) {
	defer func() { s.noteRead("finding reviews", err) }()
	// The review and its links come from one snapshot.
	tx, err := s.readTx()
	if err != nil {
		return r, false, err
	}
	defer tx.Rollback()
	r, err = reviewFromRow(tx.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, false, nil
	}
	if err == nil {
		err = s.reviewLinksQuery(tx, &r, true)
	}
	return r, err == nil, err
}

func (s *Store) reviewLinksQuery(q rowQuerier, r *model.ReviewRecord, includeScopes bool) error {
	rows, err := q.Query(`SELECT m.flag_id FROM finding_review_members m JOIN flags f ON f.id=m.flag_id WHERE m.review_id=? ORDER BY `+timestampOrderExpr("m.last_seen")+` DESC,m.flag_id LIMIT 100`, r.ID)
	if err != nil {
		return err
	}
	r.SourceIDs = []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			break
		}
		r.SourceIDs = append(r.SourceIDs, id)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		return err
	}
	sourceFlags := make([]model.Flag, 0, len(r.SourceIDs))
	for _, id := range r.SourceIDs {
		f, found, err := s.flagResultQuery(q, id)
		if err != nil {
			return err
		}
		if !found || !reviewContextMatchesFlag(*r, f) {
			return ErrReviewConflict
		}
		sourceFlags = append(sourceFlags, f)
	}
	r.EvidenceAvailable = len(r.SourceIDs) > 0
	var available int
	if err = q.QueryRow(`SELECT COUNT(*) FROM flags WHERE id=?`, r.EvidenceFlagID).Scan(&available); err != nil {
		return err
	}
	r.EvidenceFlagAvailable = available == 1
	r.AvailableScopes = nil
	if includeScopes && r.EvidenceAvailable && r.ReviewState != "closed_reported" && (r.Decision == nil || r.Decision.Action != "expect" || r.Decision.Revision != r.Revision) {
		r.AvailableScopes = []model.ScopeChoice{{Kind: "once"}}
		complete := true
		for _, f := range sourceFlags {
			coordinates, e := model.ReadConnectScopes(f)
			if e != nil {
				complete = false
				break
			}
			for _, g := range coordinates {
				model.ScopeChoice{Kind: "session"}.Apply(&g, time.Now().UTC())
				if g.Validate() != nil || !scopeSession(q, g) {
					complete = false
					break
				}
			}
			if !complete {
				break
			}
		}
		if complete {
			r.AvailableScopes = append(r.AvailableScopes, model.ScopeChoice{Kind: "session"}, model.ScopeChoice{Kind: "exact", Expiry: "24h"}, model.ScopeChoice{Kind: "exact", Expiry: "7d"})
		}
	}
	rows, err = q.Query(`SELECT id FROM incidents WHERE flag_id IN (SELECT flag_id FROM finding_review_members WHERE review_id=?)
 UNION SELECT id FROM incidents WHERE COALESCE(rule,'')=? AND COALESCE(session_id,'')=? AND id IN (SELECT incident_id FROM incident_flags WHERE flag_id IN (SELECT flag_id FROM finding_review_members WHERE review_id=?)) ORDER BY id LIMIT 100`, r.ID, r.Context.Rule, r.Context.SessionID, r.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	r.IncidentIDs = []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			return err
		}
		r.IncidentIDs = append(r.IncidentIDs, id)
	}
	return rows.Err()
}

type ReviewPage struct {
	Reviews  []model.ReviewRecord `json:"reviews"`
	Next     string               `json:"next,omitempty"`
	Degraded bool                 `json:"degraded"`
}

func (s *Store) ListFindingReviews(after string, limit int) (page ReviewPage, err error) {
	return s.ListFindingReviewsState(after, limit, "")
}

func (s *Store) ListFindingReviewsState(after string, limit int, state string) (page ReviewPage, err error) {
	return s.listFindingReviews(after, limit, state, "")
}

// ListSessionFindingReviews reads the newest retained reviews for one exact
// session, including reported closure. It does not change review or permission.
func (s *Store) ListSessionFindingReviews(sessionID string) (ReviewPage, error) {
	if sessionID == "" {
		return ReviewPage{}, fmt.Errorf("session identity required")
	}
	return s.listFindingReviews("", 100, "", sessionID)
}

func (s *Store) listFindingReviews(after string, limit int, state, sessionID string) (ReviewPage, error) {
	// The page and its links come from one snapshot.
	tx, err := s.readTx()
	if err != nil {
		s.noteRead("finding reviews", err)
		return ReviewPage{Reviews: []model.ReviewRecord{}, Degraded: true}, err
	}
	defer tx.Rollback()
	return s.listFindingReviewsQuery(tx, after, limit, state, sessionID, true)
}

func (s *Store) listFindingReviewsQuery(q rowQuerier, after string, limit int, state, sessionID string, includeScopes bool) (page ReviewPage, err error) {
	defer func() {
		s.noteRead("finding reviews", err)
		if err != nil {
			page = ReviewPage{Reviews: []model.ReviewRecord{}, Degraded: true}
		}
	}()
	limit = min(max(limit, 1), 100)
	page.Reviews = []model.ReviewRecord{}
	query := `SELECT id,state,record_json FROM finding_reviews WHERE id>? AND (?='' OR state=?) ORDER BY id LIMIT ?`
	args := []any{after, state, state, limit + 1}
	if sessionID != "" {
		query = `SELECT id,state,record_json FROM finding_reviews WHERE session_id=? ORDER BY ` + timestampOrderExpr("last_seen") + ` DESC,id DESC LIMIT ?`
		args = []any{sessionID, limit + 1}
	}
	rows, err := q.Query(query, args...)
	if err != nil {
		page.Degraded = true
		return
	}
	for rows.Next() {
		var r model.ReviewRecord
		if r, err = reviewFromRow(rows); err != nil {
			break
		}
		page.Reviews = append(page.Reviews, r)
	}
	if err == nil {
		err = rows.Err()
	}
	rows.Close()
	if err != nil {
		page.Degraded = true
		return
	}
	if len(page.Reviews) > limit {
		page.Reviews = page.Reviews[:limit]
		page.Next = page.Reviews[limit-1].ID
	}
	for i := range page.Reviews {
		if err = s.reviewLinksQuery(q, &page.Reviews[i], includeScopes); err != nil {
			page.Degraded = true
			return
		}
	}
	h := s.WriteHealth()
	page.Degraded = slices.Contains(h.Active, "finding reviews")
	return
}

// FindingReviewID resolves coverage without returning bounded history links.
func (s *Store) FindingReviewID(flagID string) (id string, readErr error) {
	defer func() { s.noteRead("finding reviews", readErr) }()
	// The membership, flag and review come from one snapshot.
	tx, err := s.readTx()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	return s.findingReviewID(tx, flagID)
}

// AttachFindingReviewIDs preserves core flags and valid sibling links while
// reporting a failed enrichment once for the whole batch. It only reads, so
// it does not take mu.
func (s *Store) AttachFindingReviewIDs(flags []model.Flag) error {
	if len(flags) == 0 {
		return nil
	}
	var readErr error
	for i := range flags {
		id, err := s.findingReviewID(s.db, flags[i].ID)
		flags[i].ReviewID = id
		if readErr == nil {
			readErr = err
		}
	}
	s.noteRead("finding reviews", readErr)
	return readErr
}

func (s *Store) findingReviewID(q rowQuerier, flagID string) (string, error) {
	var id, key string
	err := q.QueryRow(`SELECT review_id,source_key FROM finding_review_members WHERE flag_id=?`, flagID).Scan(&id, &key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	f, found, err := s.flagResultQuery(q, flagID)
	if err != nil {
		return "", err
	}
	if !found || model.ReviewEvidenceKey(f, model.AssessFinding(f)) != key {
		return "", nil
	}
	// Membership alone is not a usable link: the canonical target must still
	// exist and satisfy the same identity/state checks as review detail reads.
	r, err := reviewFromRow(q.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return "", errors.New("finding review link target missing")
	}
	if err != nil {
		return "", err
	}
	if !reviewContextMatchesFlag(r, f) {
		return "", ErrReviewConflict
	}
	return r.ID, nil
}

// A membership row cannot transfer evidence between review contexts. Promotion
// collisions keep stable review IDs while isolating their earlier decisions.
func reviewContextMatchesFlag(r model.ReviewRecord, f model.Flag) bool {
	c := r.Context
	switch c.Attribution {
	case "source-only":
		return c.Key() == model.ContextForReview(f, false).Key()
	case "stored-session":
		return c.Key() == model.ContextForReview(f, true).Key()
	case "promoted-source":
		want := model.ContextForReview(f, true)
		if want.Attribution != "stored-session" || c.SourceID != r.ID {
			return false
		}
		c.Attribution, c.SourceID = want.Attribution, want.SourceID
		return c.Key() == want.Key()
	default:
		return false
	}
}

func (s *Store) DecideFindingReview(req model.ReviewDecisionRequest) (receipt model.ReviewDecisionReceipt, err error) {
	if req.Revision < 1 || (req.Action != "acknowledge" && req.Action != "close_reported" && req.Action != "expect") ||
		(req.Action == "expect" && (req.Scope == nil || req.Scope.Validate() != nil)) || (req.Action != "expect" && req.Scope != nil) {
		return receipt, fmt.Errorf("invalid review decision")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	defer func() {
		if err != nil && !errors.Is(err, ErrReviewConflict) && !errors.Is(err, ErrReviewMissing) {
			s.noteWrite("finding reviews", err)
		}
	}()
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer tx.Rollback()
	r, err := reviewFromRow(tx.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, req.ID))
	if errors.Is(err, sql.ErrNoRows) {
		return receipt, ErrReviewMissing
	}
	if err != nil {
		return
	}
	if r.Revision != req.Revision {
		return receipt, ErrReviewConflict
	}
	sources, e := reviewSourcesTx(tx, r.ID)
	if e != nil {
		return receipt, e
	}
	for _, v := range sources {
		if !reviewContextMatchesFlag(r, v.flag) || model.ReviewEvidenceKey(v.flag, model.AssessFinding(v.flag)) != v.key {
			return receipt, ErrReviewConflict
		}
	}
	var n int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM flags f JOIN finding_review_members m ON m.flag_id=f.id WHERE m.review_id=?`, req.ID).Scan(&n); err != nil {
		return
	}
	if n == 0 {
		return receipt, ErrReviewMissing
	}
	var at string
	err = tx.QueryRow(`SELECT at FROM finding_review_actions WHERE review_id=? AND revision=? AND action=?`, req.ID, req.Revision, req.Action).Scan(&at)
	if err == nil {
		receipt = model.ReviewDecisionReceipt{ID: req.ID, Revision: req.Revision, Action: req.Action}
		receipt.At, _ = time.Parse(time.RFC3339Nano, at)
		if req.Action == "expect" {
			var choice, ids string
			if err = tx.QueryRow(`SELECT choice_json,ids_json FROM decision_scope_receipts WHERE review_id=? AND revision=?`, req.ID, req.Revision).Scan(&choice, &ids); err != nil {
				return receipt, err
			}
			b, _ := json.Marshal(req.Scope)
			if choice != string(b) {
				return receipt, ErrReviewConflict
			}
			if err = json.Unmarshal([]byte(ids), &receipt.ScopeIDs); err != nil {
				return receipt, err
			}
		}
		return receipt, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return
	}
	if r.ReviewState == "closed_reported" {
		return receipt, ErrReviewConflict
	}
	receipt = model.ReviewDecisionReceipt{ID: req.ID, Revision: req.Revision, Action: req.Action, At: time.Now().UTC()}
	if req.Action == "expect" {
		if err = createReviewScopesTx(tx, req, sources, &receipt); err != nil {
			return receipt, err
		}
	}
	if _, err = tx.Exec(`UPDATE flags SET acknowledged=COALESCE(NULLIF(acknowledged,''),?) WHERE id IN (SELECT flag_id FROM finding_review_members WHERE review_id=?)`, receipt.At.Format(time.RFC3339Nano), req.ID); err != nil {
		return
	}
	r.ReviewState = "reviewed"
	if req.Action == "close_reported" {
		r.ReviewState = "closed_reported"
	}
	r.ReviewedRevision = r.Revision
	r.Decision = &receipt
	r.Assessment.ReviewState = r.ReviewState
	if err = saveReview(tx, r); err != nil {
		return
	}
	if _, err = tx.Exec(`INSERT INTO finding_review_actions VALUES (?,?,?,?)`, req.ID, req.Revision, req.Action, receipt.At.Format(time.RFC3339Nano)); err != nil {
		return
	}
	// Bound receipts per review; the latest receipt remains in record_json.
	if _, err = tx.Exec(`DELETE FROM finding_review_actions WHERE review_id=? AND revision<?`, req.ID, r.Revision-100); err != nil {
		return
	}
	err = tx.Commit()
	if err == nil {
		s.flagsChanged()
		s.noteWrite("finding reviews", nil)
	}
	return
}

// backfillFindingReviews is restart-safe and bounded by the existing flag cap.
// Each page of flags is read in two statements and observed, in rowid order,
// in one transaction. Reads close before starting writes (the store owns one
// SQLite connection).
func (s *Store) backfillFindingReviews() error {
	var cursor int64
	var allIDs []string
	var firstErr error
	for {
		rows, err := s.db.Query(`SELECT rowid,id FROM flags WHERE rule='sensitive-read-then-connect' AND rowid>? ORDER BY rowid LIMIT 100`, cursor)
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err = rows.Scan(&cursor, &id); err != nil {
				break
			}
			ids = append(ids, id)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
		if len(ids) == 0 {
			s.mu.Lock()
			s.syncLegacyReviewsLocked(allIDs)
			s.noteWrite("finding reviews", firstErr)
			s.mu.Unlock()
			return firstErr
		}
		allIDs = append(allIDs, ids...)
		list, err := json.Marshal(ids)
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
		rows, err = s.db.Query(flagSelect+` WHERE id IN (SELECT value FROM json_each(?))`, string(list))
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
		page, err := scanFlagsResult(rows)
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
		byID := make(map[string]model.Flag, len(page))
		for _, f := range page {
			byID[f.ID] = f
		}
		obs := make([]reviewObservation, 0, len(page))
		for _, id := range ids {
			if f, ok := byID[id]; ok {
				obs = append(obs, reviewObservation{f, model.AssessFinding(f)})
			}
		}
		s.mu.Lock()
		_, err = s.observeFindingReviewsLocked(obs)
		if errors.Is(err, ErrReviewConflict) {
			for _, o := range obs {
				_, itemErr := s.observeFindingReviewsLocked([]reviewObservation{o})
				if errors.Is(itemErr, ErrReviewConflict) {
					healed, healErr := s.healUnreviewedSameProcessDriftLocked(o.flag, o.assessment)
					if healErr != nil {
						itemErr = healErr
					} else if healed {
						itemErr = nil
					}
				}
				if itemErr != nil && firstErr == nil {
					firstErr = itemErr
				}
			}
			err = nil
		}
		s.mu.Unlock()
		if err != nil {
			s.mu.Lock()
			s.noteWrite("finding reviews", err)
			s.mu.Unlock()
			return err
		}
	}
}

// healUnreviewedSameProcessDriftLocked repairs a flag whose session_id was
// previously overwritten by PutFlag without RekeySession when the prior review
// has no decision or actions and both sessions represent the same OS process.
func (s *Store) healUnreviewedSameProcessDriftLocked(f model.Flag, a model.FindingAssessment) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	var priorID string
	if err := tx.QueryRow(`SELECT review_id FROM finding_review_members WHERE flag_id=?`, f.ID).Scan(&priorID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	prior, err := reviewFromRow(tx.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, priorID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if prior.ReviewState != "unreviewed" || prior.Decision != nil {
		return false, nil
	}
	var actions int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM finding_review_actions WHERE review_id=?`, priorID).Scan(&actions); err != nil {
		return false, err
	}
	if actions != 0 {
		return false, nil
	}
	if prior.Context.SessionID == "" || f.SessionID == "" || prior.Context.SessionID == f.SessionID {
		return false, nil
	}
	reliable, err := reliableReviewSession(tx, f.SessionID)
	if err != nil {
		return false, err
	}
	c := model.ContextForReview(f, reliable)
	if prior.Context.Rule != c.Rule ||
		prior.Context.Workspace != c.Workspace ||
		!slices.Equal(prior.Context.Readers, c.Readers) ||
		!slices.Equal(prior.Context.Resources, c.Resources) ||
		!slices.Equal(prior.Context.Destinations, c.Destinations) {
		return false, nil
	}
	var oldHarness, oldStarted, newHarness, newStarted string
	if err := tx.QueryRow(`SELECT COALESCE(harness,''),COALESCE(root_started_at,'') FROM sessions WHERE id=?`, prior.Context.SessionID).Scan(&oldHarness, &oldStarted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if err := tx.QueryRow(`SELECT COALESCE(harness,''),COALESCE(root_started_at,'') FROM sessions WHERE id=?`, f.SessionID).Scan(&newHarness, &newStarted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if oldHarness == "" || oldStarted == "" || oldHarness != newHarness || oldStarted != newStarted {
		return false, nil
	}
	if _, err := tx.Exec(`DELETE FROM finding_review_members WHERE flag_id=?`, f.ID); err != nil {
		return false, err
	}
	var remaining int
	if err := tx.QueryRow(`SELECT COALESCE(SUM(count),0) FROM finding_review_members WHERE review_id=?`, priorID).Scan(&remaining); err != nil {
		return false, err
	}
	if remaining == 0 {
		if _, err := tx.Exec(`DELETE FROM finding_reviews WHERE id=?`, priorID); err != nil {
			return false, err
		}
	} else {
		prior.Count = remaining
		if err := saveReview(tx, prior); err != nil {
			return false, err
		}
	}
	if _, err := observeReviewTx(tx, f, a); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.flagsChanged()
	return true, nil
}

// Legacy clients still acknowledge source flags. Reflect a legacy receipt
// only when every current member is acknowledged and its projection matches.
func (s *Store) syncLegacyReviewsLocked(ids []string) {
	for _, id := range ids {
		var reviewID string
		if err := s.db.QueryRow(`SELECT review_id FROM finding_review_members WHERE flag_id=?`, id).Scan(&reviewID); err != nil {
			continue
		}
		r, err := reviewFromRow(s.db.QueryRow(`SELECT id,state,record_json FROM finding_reviews WHERE id=?`, reviewID))
		if err != nil || r.Decision != nil {
			continue
		}
		rows, err := s.db.Query(`SELECT m.flag_id,m.source_key,COALESCE(f.acknowledged,'') FROM finding_review_members m JOIN flags f ON f.id=m.flag_id WHERE m.review_id=?`, reviewID)
		if err != nil {
			s.noteWrite("finding reviews", err)
			continue
		}
		type source struct{ id, key, at string }
		var sources []source
		for rows.Next() {
			var v source
			if err = rows.Scan(&v.id, &v.key, &v.at); err != nil {
				break
			}
			sources = append(sources, v)
		}
		if err == nil {
			err = rows.Err()
		}
		rows.Close()
		if err != nil {
			s.noteWrite("finding reviews", err)
			continue
		}
		all := len(sources) > 0
		var at time.Time
		var closedAt time.Time
		closed, undatedClosure := false, false
		for _, v := range sources {
			f, ok := s.getFlagLocked(v.id)
			stamp, e := time.Parse(time.RFC3339Nano, v.at)
			if !ok || model.ReviewEvidenceKey(f, model.AssessFinding(f)) != v.key {
				all = false
				break
			}
			var resolved sql.NullString
			legacyErr := s.db.QueryRow(`SELECT resolved_at FROM incidents WHERE status='resolved' AND (flag_id=? OR (COALESCE(rule,'')=? AND COALESCE(session_id,'')=? AND id IN (`+incidentsForFlagSQL+`))) ORDER BY `+timestampOrderExpr("created_at")+` DESC LIMIT 1`, v.id, r.Context.Rule, r.Context.SessionID, v.id).Scan(&resolved)
			if legacyErr == nil {
				closed = true
				resolvedAt, parseErr := time.Parse(time.RFC3339Nano, resolved.String)
				if parseErr != nil {
					undatedClosure = true
				} else if resolvedAt.After(closedAt) {
					closedAt = resolvedAt
				}
			} else if !errors.Is(legacyErr, sql.ErrNoRows) {
				s.noteWrite("finding reviews", legacyErr)
				all = false
				break
			} else if e != nil {
				all = false
				break
			}
			if stamp.After(at) {
				at = stamp
			}
		}
		if !all {
			continue
		}
		r.ReviewState = "reviewed"
		r.ReviewedRevision = r.Revision
		r.Assessment.ReviewState = r.ReviewState
		r.Decision = &model.ReviewDecisionReceipt{ID: r.ID, Revision: r.Revision, Action: "acknowledge", At: at, Source: "legacy-source-state"}
		if closed {
			r.ReviewState = "closed_reported"
			r.Assessment.ReviewState = r.ReviewState
			if undatedClosure {
				r.Decision = nil
			} else {
				r.Decision = &model.ReviewDecisionReceipt{ID: r.ID, Revision: r.Revision, Action: "close_reported", At: closedAt, Source: "legacy-incident-status"}
			}
		}
		tx, e := s.db.Begin()
		if e != nil {
			s.noteWrite("finding reviews", e)
			continue
		}
		e = saveReview(tx, r)
		if e == nil {
			e = tx.Commit()
		} else {
			tx.Rollback()
		}
		s.noteWrite("finding reviews", e)
	}
}
