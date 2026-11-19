package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// DecisionRecord is one row of the decision log: an assessment of an
// incident, the model that made it and the evidence it saw.
type DecisionRecord struct {
	ID           string         `json:"id"`
	IncidentID   string         `json:"incident_id"`
	Time         time.Time      `json:"time"`
	By           string         `json:"by"` // analyst:<name>
	Model        string         `json:"model,omitempty"`
	ModelVersion string         `json:"model_version,omitempty"`
	EvidenceHash string         `json:"evidence_hash,omitempty"`
	Verdict      string         `json:"verdict"`
	Confidence   float64        `json:"confidence"`
	Answers      []model.Answer `json:"answers"`
	// ActionIDs are the actions the assessment's proposals became.
	ActionIDs []string `json:"action_ids"`
	// For scorers: the hash of the state sent and the questions' version.
	StateHash        string `json:"state_hash,omitempty"`
	QuestionsVersion int    `json:"questions_version,omitempty"`
	// Error is why the call gave no usable answer (a timeout, a malformed
	// response); Verdict is then "unknown".
	Error     string `json:"error,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	TokensIn  int    `json:"tokens_in,omitempty"`
	TokensOut int    `json:"tokens_out,omitempty"`
	// Labels is operator feedback on this assessment, its incident or one of
	// its actions (filled by FindDecisions).
	Labels []DecisionLabel `json:"labels"`
}

// DecisionLabel is operator feedback. It names at least one of an
// assessment, an incident or an action.
type DecisionLabel struct {
	ID         int64     `json:"id"`
	DecisionID string    `json:"decision_id,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
	ActionID   string    `json:"action_id,omitempty"`
	Label      string    `json:"label"` // benign, malicious (incidents); confirm, reject (assessments, actions)
	Actor      string    `json:"actor"`
	Note       string    `json:"note,omitempty"`
	Time       time.Time `json:"time"`
}

// DecisionFilter selects decision-log rows; empty fields match all.
type DecisionFilter struct {
	ID         string
	IncidentID string
	By         string
	Since      time.Time
	Limit      int // default 100, max 1000
}

// SaveDecision appends an assessment to the decision log.
func (s *Store) SaveDecision(ctx context.Context, d DecisionRecord) error {
	if d.ID == "" || d.IncidentID == "" || d.By == "" {
		return errors.New("decision log: id, incident and by are required")
	}
	answers, err := json.Marshal(emptyIfNilSlice(d.Answers))
	if err != nil {
		return err
	}
	acts, err := json.Marshal(emptyIfNilSlice(d.ActionIDs))
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO decision_log(id,incident_id,time,by,model,model_version,evidence_hash,verdict,confidence,answers,action_ids,
		state_hash,questions_version,error,latency_ms,tokens_in,tokens_out)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.IncidentID, d.Time.UnixNano(), d.By, d.Model, d.ModelVersion, d.EvidenceHash, d.Verdict, d.Confidence, string(answers), string(acts),
		d.StateHash, d.QuestionsVersion, d.Error, d.LatencyMS, d.TokensIn, d.TokensOut)
	return err
}

// DecisionTokensSince sums the tokens of the decision-log rows since a
// time, per decision maker ("analyst:anthropic", "scorer:scorer.jev"), so a
// restart does not hand them a fresh day (the ledger is in memory).
func (s *Store) DecisionTokensSince(ctx context.Context, since time.Time) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT by, COALESCE(SUM(tokens_in+tokens_out),0) FROM decision_log WHERE time>=? GROUP BY by`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var by string
		var n int
		if err := rows.Scan(&by, &n); err != nil {
			return nil, err
		}
		out[by] = n
	}
	return out, rows.Err()
}

// FindDecisions returns decision-log rows, newest first, each with the
// labels that apply to it.
func (s *Store) FindDecisions(ctx context.Context, f DecisionFilter) ([]DecisionRecord, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	var since int64
	if !f.Since.IsZero() {
		since = f.Since.UnixNano()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,incident_id,time,by,model,model_version,evidence_hash,verdict,confidence,answers,action_ids,
		state_hash,questions_version,error,latency_ms,tokens_in,tokens_out
		FROM decision_log WHERE (?='' OR id=?) AND (?='' OR incident_id=?) AND (?='' OR by=?) AND time>=? ORDER BY time DESC, id DESC LIMIT ?`,
		f.ID, f.ID, f.IncidentID, f.IncidentID, f.By, f.By, since, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DecisionRecord
	for rows.Next() {
		var d DecisionRecord
		var ts int64
		var answers, acts string
		if err := rows.Scan(&d.ID, &d.IncidentID, &ts, &d.By, &d.Model, &d.ModelVersion, &d.EvidenceHash, &d.Verdict, &d.Confidence, &answers, &acts,
			&d.StateHash, &d.QuestionsVersion, &d.Error, &d.LatencyMS, &d.TokensIn, &d.TokensOut); err != nil {
			return nil, err
		}
		d.Time = time.Unix(0, ts).UTC()
		if err := json.Unmarshal([]byte(answers), &d.Answers); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(acts), &d.ActionIDs); err != nil {
			return nil, err
		}
		d.Answers, d.ActionIDs, d.Labels = emptyIfNilSlice(d.Answers), emptyIfNilSlice(d.ActionIDs), []DecisionLabel{}
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	return out, s.attachLabels(ctx, out)
}

// attachLabels adds to each record the labels on it, on its incident and on
// its actions.
func (s *Store) attachLabels(ctx context.Context, ds []DecisionRecord) error {
	var args []any
	in := func(col string, vals []string) string {
		if len(vals) == 0 {
			return "0"
		}
		for _, v := range vals {
			args = append(args, v)
		}
		return col + " IN (" + strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",") + ")"
	}
	var ids, incs, acts []string
	for _, d := range ds {
		ids = append(ids, d.ID)
		incs = append(incs, d.IncidentID)
		acts = append(acts, d.ActionIDs...)
	}
	slices.Sort(incs)
	incs = slices.Compact(incs)
	q := `SELECT id,decision_id,incident_id,action_id,label,actor,note,time FROM decision_labels WHERE ` +
		in("decision_id", ids) + ` OR ` + in("incident_id", incs) + ` OR ` + in("action_id", acts) + ` ORDER BY time, id`
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var l DecisionLabel
		var ts int64
		if err := rows.Scan(&l.ID, &l.DecisionID, &l.IncidentID, &l.ActionID, &l.Label, &l.Actor, &l.Note, &ts); err != nil {
			return err
		}
		l.Time = time.Unix(0, ts).UTC()
		for i := range ds {
			if labelApplies(l, &ds[i]) {
				ds[i].Labels = append(ds[i].Labels, l)
			}
		}
	}
	return rows.Err()
}

// labelApplies: a label on an assessment applies to that assessment only;
// one on an incident or an action applies to every assessment of it.
func labelApplies(l DecisionLabel, d *DecisionRecord) bool {
	if l.DecisionID != "" {
		return l.DecisionID == d.ID
	}
	return (l.IncidentID != "" && l.IncidentID == d.IncidentID) || (l.ActionID != "" && slices.Contains(d.ActionIDs, l.ActionID))
}

// SaveLabel stores operator feedback and returns its id.
func (s *Store) SaveLabel(ctx context.Context, l DecisionLabel) (int64, error) {
	if l.Label == "" || l.Actor == "" || l.Time.IsZero() {
		return 0, errors.New("decision label: label, actor and time are required")
	}
	if l.DecisionID == "" && l.IncidentID == "" && l.ActionID == "" {
		return 0, errors.New("decision label: name an assessment, an incident or an action")
	}
	res, err := s.w.ExecContext(ctx, `INSERT INTO decision_labels(decision_id,incident_id,action_id,label,actor,note,time) VALUES (?,?,?,?,?,?,?)`,
		l.DecisionID, l.IncidentID, l.ActionID, l.Label, l.Actor, l.Note, l.Time.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// LabelFilter selects labels; empty fields match all. Labels are returned
// newest first.
type LabelFilter struct {
	IncidentID string // labels on this incident (not on its assessments)
	DecisionID string
	ActionID   string
	Limit      int // default 100, max 1000
}

// FindLabels returns operator labels, newest first.
func (s *Store) FindLabels(ctx context.Context, f LabelFilter) ([]DecisionLabel, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,decision_id,incident_id,action_id,label,actor,note,time FROM decision_labels
		WHERE (?='' OR incident_id=?) AND (?='' OR decision_id=?) AND (?='' OR action_id=?) ORDER BY time DESC, id DESC LIMIT ?`,
		f.IncidentID, f.IncidentID, f.DecisionID, f.DecisionID, f.ActionID, f.ActionID, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DecisionLabel{}
	for rows.Next() {
		var l DecisionLabel
		var ts int64
		if err := rows.Scan(&l.ID, &l.DecisionID, &l.IncidentID, &l.ActionID, &l.Label, &l.Actor, &l.Note, &ts); err != nil {
			return nil, err
		}
		l.Time = time.Unix(0, ts).UTC()
		out = append(out, l)
	}
	return out, rows.Err()
}

func emptyIfNilSlice[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
