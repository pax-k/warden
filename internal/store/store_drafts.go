package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Rule draft statuses.
const (
	DraftPending  = "draft"
	DraftApproved = "approved"
	DraftRejected = "rejected"
	DraftRetired  = "retired" // was approved, later removed by the operator
)

// RuleDraft is a proposed detection rule awaiting the operator's review.
type RuleDraft struct {
	ID        string `json:"id"`
	RuleID    string `json:"rule_id"`
	YAML      string `json:"yaml"`
	Rationale string `json:"rationale,omitempty"`
	By        string `json:"by"`
	Status    string `json:"status" tstype:"'draft' | 'approved' | 'rejected' | 'retired'"`
	// Mode is how an approved draft runs: "monitor" (decides, never
	// executes) until the operator promotes it to "enforce".
	Mode    string          `json:"mode" tstype:"'monitor' | 'enforce'"`
	Result  json.RawMessage `json:"result" tstype:"SimResult"`
	Created time.Time       `json:"created"`
	Decided *time.Time      `json:"decided,omitempty"`
}

// Draft modes.
const (
	ModeMonitor = "monitor"
	ModeEnforce = "enforce"
)

// SaveDraft inserts a rule draft.
func (s *Store) SaveDraft(ctx context.Context, d RuleDraft) error {
	res := string(d.Result)
	if res == "" {
		res = "{}"
	}
	if d.Mode == "" {
		d.Mode = ModeMonitor
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO rule_drafts(id,rule_id,yaml,rationale,by,status,result,created,mode) VALUES (?,?,?,?,?,?,?,?,?)`,
		d.ID, d.RuleID, d.YAML, d.Rationale, d.By, d.Status, res, d.Created.UnixNano(), d.Mode)
	return err
}

// SetDraftResult replaces a pending draft's simulation result: a YARA
// draft's clean scan arrives from warden-scan.service after the draft was
// created (I8c). It returns ErrNotFound unless the draft is pending.
func (s *Store) SetDraftResult(ctx context.Context, id string, result json.RawMessage) error {
	res, err := s.w.ExecContext(ctx, `UPDATE rule_drafts SET result=? WHERE id=? AND status=?`, string(result), id, DraftPending)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetDraftMode changes an approved draft's mode; it returns ErrNotFound if
// the draft is not approved.
func (s *Store) SetDraftMode(ctx context.Context, id, mode string) error {
	if mode != ModeMonitor && mode != ModeEnforce {
		return errors.New("draft mode must be monitor or enforce")
	}
	res, err := s.w.ExecContext(ctx, `UPDATE rule_drafts SET mode=? WHERE id=? AND status=?`, mode, id, DraftApproved)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ApprovedDraftMode returns the mode of the approved draft for a rule id.
// ok is false when no approved draft has that rule id (a rule file someone
// placed by hand).
func (s *Store) ApprovedDraftMode(ctx context.Context, ruleID string) (mode string, ok bool, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT mode FROM rule_drafts WHERE rule_id=? AND status=? ORDER BY decided DESC LIMIT 1`, ruleID, DraftApproved).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return mode, err == nil, err
}

const draftCols = `id,rule_id,yaml,rationale,by,status,result,created,decided,mode`

func scanDraft(sc interface{ Scan(...any) error }) (RuleDraft, error) {
	var d RuleDraft
	var res string
	var created, decided int64
	if err := sc.Scan(&d.ID, &d.RuleID, &d.YAML, &d.Rationale, &d.By, &d.Status, &res, &created, &decided, &d.Mode); err != nil {
		return d, err
	}
	d.Result, d.Created = json.RawMessage(res), time.Unix(0, created).UTC()
	if decided > 0 {
		t := time.Unix(0, decided).UTC()
		d.Decided = &t
	}
	return d, nil
}

// GetDraft loads one rule draft.
func (s *Store) GetDraft(ctx context.Context, id string) (RuleDraft, error) {
	d, err := scanDraft(s.db.QueryRowContext(ctx, `SELECT `+draftCols+` FROM rule_drafts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// ListDrafts returns drafts, newest first, optionally filtered by status.
func (s *Store) ListDrafts(ctx context.Context, status string, limit int) ([]RuleDraft, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+draftCols+` FROM rule_drafts WHERE (?='' OR status=?) ORDER BY created DESC LIMIT ?`, status, status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleDraft
	for rows.Next() {
		d, err := scanDraft(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// SetDraftStatus moves a draft from one status to another; it returns
// ErrNotFound if the draft is not currently in the from status.
func (s *Store) SetDraftStatus(ctx context.Context, id, from, to string, at time.Time) error {
	res, err := s.w.ExecContext(ctx, `UPDATE rule_drafts SET status=?, decided=? WHERE id=? AND status=?`, to, at.UnixNano(), id, from)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// CountDrafts counts drafts with a status.
func (s *Store) CountDrafts(ctx context.Context, status string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rule_drafts WHERE status=?`, status).Scan(&n)
	return n, err
}
