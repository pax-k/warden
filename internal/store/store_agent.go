package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Agent run statuses.
const (
	RunRunning = "running"
	RunDone    = "done"
	RunFailed  = "failed"
	RunSkipped = "skipped" // budget used up, paused, nothing to do
)

// Agent item states and kinds.
const (
	ItemOpen      = "open"
	ItemDone      = "done"
	ItemDismissed = "dismissed"

	ItemCase       = "case"     // an investigation of an incident
	ItemBriefing   = "briefing" // A1b
	ItemFYI        = "fyi"
	ItemSuggestion = "suggestion" // a rule draft to review (A3a)
)

// AgentTraceStep is one tool call in a run, as the operator sees it.
type AgentTraceStep struct {
	Tool    string `json:"tool"`
	OK      bool   `json:"ok"`
	Summary string `json:"summary,omitempty"`
}

// AgentRun is one run of an agent job.
type AgentRun struct {
	ID        string           `json:"id"`
	Job       string           `json:"job"`
	Ref       string           `json:"ref,omitempty"`     // what it was about (an incident id)
	Trigger   string           `json:"trigger,omitempty"` // what started it (incident, manual, timer)
	Model     string           `json:"model,omitempty"`
	Status    string           `json:"status" tstype:"'running' | 'done' | 'failed' | 'skipped'"`
	TokensIn  int              `json:"tokens_in"`
	TokensOut int              `json:"tokens_out"`
	Trace     []AgentTraceStep `json:"trace"`
	Error     string           `json:"error,omitempty"`
	Started   time.Time        `json:"started"`
	Finished  *time.Time       `json:"finished,omitempty"`
}

// AgentItem is one entry in the operator's inbox.
type AgentItem struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind" tstype:"'case' | 'briefing' | 'fyi' | 'suggestion'"`
	Priority string    `json:"priority" tstype:"'urgent' | 'normal' | 'low'"`
	Job      string    `json:"job"`
	Ref      string    `json:"ref,omitempty"`
	Title    string    `json:"title"`
	Body     string    `json:"body,omitempty"` // model-written text: render as plain text
	State    string    `json:"state" tstype:"'open' | 'done' | 'dismissed'"`
	Reason   string    `json:"reason,omitempty"` // why it was dismissed
	RunID    string    `json:"run_id,omitempty"`
	Created  time.Time `json:"created"`
	Updated  time.Time `json:"updated"`
}

// SaveRun inserts or updates a run.
func (s *Store) SaveRun(ctx context.Context, r AgentRun) error {
	if r.ID == "" || r.Job == "" || r.Status == "" {
		return errors.New("agent run: id, job and status are required")
	}
	trace, err := json.Marshal(r.Trace)
	if err != nil {
		return err
	}
	if r.Trace == nil {
		trace = []byte("[]")
	}
	var fin int64
	if r.Finished != nil {
		fin = r.Finished.UnixNano()
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO agent_runs(id,job,ref,trigger,model,status,tokens_in,tokens_out,trace,error,started,finished)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET model=excluded.model, status=excluded.status, tokens_in=excluded.tokens_in,
			tokens_out=excluded.tokens_out, trace=excluded.trace, error=excluded.error, finished=excluded.finished`,
		r.ID, r.Job, r.Ref, r.Trigger, r.Model, r.Status, r.TokensIn, r.TokensOut, string(trace), r.Error, r.Started.UnixNano(), fin)
	return err
}

const runCols = `id,job,ref,trigger,model,status,tokens_in,tokens_out,trace,error,started,finished`

func scanRun(sc interface{ Scan(...any) error }) (AgentRun, error) {
	var r AgentRun
	var trace string
	var started, fin int64
	if err := sc.Scan(&r.ID, &r.Job, &r.Ref, &r.Trigger, &r.Model, &r.Status, &r.TokensIn, &r.TokensOut, &trace, &r.Error, &started, &fin); err != nil {
		return r, err
	}
	_ = json.Unmarshal([]byte(trace), &r.Trace)
	r.Started = time.Unix(0, started).UTC()
	if fin > 0 {
		t := time.Unix(0, fin).UTC()
		r.Finished = &t
	}
	return r, nil
}

// AgentTokensSince sums the tokens of the runs started since a time, per
// job, so a restart does not hand the agent a fresh day (the ledger is in
// memory).
func (s *Store) AgentTokensSince(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT job, COALESCE(SUM(tokens_in+tokens_out),0) FROM agent_runs WHERE started>=? GROUP BY job`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var job string
		var n int
		if err := rows.Scan(&job, &n); err != nil {
			return nil, err
		}
		out[job] = n
	}
	return out, rows.Err()
}

// Run returns one run.
func (s *Store) Run(ctx context.Context, id string) (AgentRun, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runCols+` FROM agent_runs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

// Runs lists runs, newest first; job filters when set. limit defaults to 50,
// at most 500.
func (s *Store) Runs(ctx context.Context, job string, limit int) ([]AgentRun, error) {
	limit = clampLimit(limit, 50, 500)
	rows, err := s.db.QueryContext(ctx, `SELECT `+runCols+` FROM agent_runs WHERE (?='' OR job=?) ORDER BY started DESC LIMIT ?`, job, job, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveItem inserts or updates an inbox item.
func (s *Store) SaveItem(ctx context.Context, it AgentItem) error {
	if it.ID == "" || it.Kind == "" || it.Job == "" || it.Title == "" {
		return errors.New("agent item: id, kind, job and title are required")
	}
	if it.State == "" {
		it.State = ItemOpen
	}
	if it.Priority == "" {
		it.Priority = "normal"
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO agent_items(id,kind,priority,job,ref,title,body,state,reason,run_id,created,updated)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET priority=excluded.priority, title=excluded.title, body=excluded.body,
			state=excluded.state, reason=excluded.reason, run_id=excluded.run_id, updated=excluded.updated`,
		it.ID, it.Kind, it.Priority, it.Job, it.Ref, it.Title, it.Body, it.State, it.Reason, it.RunID, it.Created.UnixNano(), it.Updated.UnixNano())
	return err
}

const itemCols = `id,kind,priority,job,ref,title,body,state,reason,run_id,created,updated`

func scanItem(sc interface{ Scan(...any) error }) (AgentItem, error) {
	var it AgentItem
	var created, updated int64
	if err := sc.Scan(&it.ID, &it.Kind, &it.Priority, &it.Job, &it.Ref, &it.Title, &it.Body, &it.State, &it.Reason, &it.RunID, &created, &updated); err != nil {
		return it, err
	}
	it.Created, it.Updated = time.Unix(0, created).UTC(), time.Unix(0, updated).UTC()
	return it, nil
}

// Item returns one inbox item.
func (s *Store) Item(ctx context.Context, id string) (AgentItem, error) {
	it, err := scanItem(s.db.QueryRowContext(ctx, `SELECT `+itemCols+` FROM agent_items WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return it, ErrNotFound
	}
	return it, err
}

// ItemFor returns the open item a job left for ref, if any.
func (s *Store) ItemFor(ctx context.Context, job, ref string) (AgentItem, error) {
	it, err := scanItem(s.db.QueryRowContext(ctx, `SELECT `+itemCols+` FROM agent_items WHERE job=? AND ref=? AND state='open' ORDER BY created DESC LIMIT 1`, job, ref))
	if errors.Is(err, sql.ErrNoRows) {
		return it, ErrNotFound
	}
	return it, err
}

// Items lists inbox items in state (all states when empty), newest first.
// limit defaults to 100, at most 1000.
func (s *Store) Items(ctx context.Context, state string, limit int) ([]AgentItem, error) {
	limit = clampLimit(limit, 100, 1000)
	rows, err := s.db.QueryContext(ctx, `SELECT `+itemCols+` FROM agent_items WHERE (?='' OR state=?) ORDER BY created DESC LIMIT ?`, state, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentItem
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// DismissItem marks an open item dismissed with a reason.
func (s *Store) DismissItem(ctx context.Context, id, reason string, at time.Time) error {
	res, err := s.w.ExecContext(ctx, `UPDATE agent_items SET state='dismissed', reason=?, updated=? WHERE id=? AND state='open'`, reason, at.UnixNano(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.Item(ctx, id); err != nil {
			return err
		}
		return fmt.Errorf("item %s is not open", id)
	}
	return nil
}

func clampLimit(n, def, max int) int {
	switch {
	case n <= 0:
		return def
	case n > max:
		return max
	}
	return n
}

// AgentFollowup is a follow-up the agent scheduled on one of its own cases.
type AgentFollowup struct {
	ID      string    `json:"id"`
	Job     string    `json:"job"`
	Ref     string    `json:"ref"`
	Depth   int       `json:"depth"`
	Due     time.Time `json:"due"`
	Created time.Time `json:"created"`
}

// SaveFollowup schedules a follow-up.
func (s *Store) SaveFollowup(ctx context.Context, f AgentFollowup) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO agent_followups(id,job,ref,depth,due,created) VALUES (?,?,?,?,?,?)`,
		f.ID, f.Job, f.Ref, f.Depth, f.Due.UnixNano(), f.Created.UnixNano())
	return err
}

// CountFollowups counts the follow-ups ever scheduled for ref.
func (s *Store) CountFollowups(ctx context.Context, ref string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_followups WHERE ref=?`, ref).Scan(&n)
	return n, err
}

// DueFollowups returns undone follow-ups due at or before now, oldest first.
func (s *Store) DueFollowups(ctx context.Context, now time.Time, limit int) ([]AgentFollowup, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,job,ref,depth,due,created FROM agent_followups WHERE done=0 AND due<=? ORDER BY due LIMIT ?`,
		now.UnixNano(), clampLimit(limit, 50, 500))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentFollowup
	for rows.Next() {
		var f AgentFollowup
		var due, created int64
		if err := rows.Scan(&f.ID, &f.Job, &f.Ref, &f.Depth, &due, &created); err != nil {
			return nil, err
		}
		f.Due, f.Created = time.Unix(0, due).UTC(), time.Unix(0, created).UTC()
		out = append(out, f)
	}
	return out, rows.Err()
}

// MarkFollowupDone marks a follow-up handed to the queue.
func (s *Store) MarkFollowupDone(ctx context.Context, id string) error {
	_, err := s.w.ExecContext(ctx, `UPDATE agent_followups SET done=1 WHERE id=?`, id)
	return err
}
