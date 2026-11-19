package store

import (
	"context"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// ScanEvents calls fn for every event matching q in ascending time order
// (Limit and Cursor are ignored). fn returning false stops the scan.
func (s *Store) ScanEvents(ctx context.Context, q module.EventQuery, fn func(model.Event) bool) error {
	where, args := eventWhere(q)
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,source,kind,src_ip,user,fields,raw FROM events WHERE `+where+` ORDER BY time, id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	// Decode row by row so a large window is never held in memory.
	for rows.Next() {
		evs, err := scanOne(rows)
		if err != nil {
			return err
		}
		if !fn(evs) {
			break
		}
	}
	return rows.Err()
}

// CountEvents counts events matching q (Limit and Cursor are ignored).
func (s *Store) CountEvents(ctx context.Context, q module.EventQuery) (int, error) {
	where, args := eventWhere(q)
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE `+where, args...).Scan(&n)
	return n, err
}

// Bucket is one histogram bar.
type Bucket struct {
	Time   time.Time      `json:"time"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
}

// EventHistogram counts events per kind in fixed buckets over [since, until).
// Empty buckets are omitted.
func (s *Store) EventHistogram(ctx context.Context, q module.EventQuery, bucket time.Duration) ([]Bucket, error) {
	if bucket <= 0 {
		bucket = time.Minute
	}
	where, args := eventWhere(q)
	b := int64(bucket)
	rows, err := s.db.QueryContext(ctx, `SELECT (time/?)*? AS b, kind, COUNT(*) FROM events WHERE `+where+` GROUP BY b, kind ORDER BY b`,
		append([]any{b, b}, args...)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Bucket
	for rows.Next() {
		var ts int64
		var kind string
		var n int
		if err := rows.Scan(&ts, &kind, &n); err != nil {
			return nil, err
		}
		t := time.Unix(0, ts).UTC()
		if len(out) == 0 || !out[len(out)-1].Time.Equal(t) {
			out = append(out, Bucket{Time: t, Counts: map[string]int{}})
		}
		cur := &out[len(out)-1]
		cur.Counts[kind] += n
		cur.Total += n
	}
	return out, rows.Err()
}

// SourceStat summarizes one source address.
type SourceStat struct {
	SrcIP string    `json:"src_ip"`
	Count int       `json:"count"`
	Kinds int       `json:"kinds"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// TopSources returns the busiest source addresses matching q.
func (s *Store) TopSources(ctx context.Context, q module.EventQuery, limit int) ([]SourceStat, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	where, args := eventWhere(q)
	rows, err := s.db.QueryContext(ctx, `SELECT src_ip, COUNT(*), COUNT(DISTINCT kind), MIN(time), MAX(time) FROM events
		WHERE src_ip<>'' AND `+where+` GROUP BY src_ip ORDER BY 2 DESC, src_ip LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SourceStat
	for rows.Next() {
		var st SourceStat
		var first, last int64
		if err := rows.Scan(&st.SrcIP, &st.Count, &st.Kinds, &first, &last); err != nil {
			return nil, err
		}
		st.First, st.Last = time.Unix(0, first).UTC(), time.Unix(0, last).UTC()
		out = append(out, st)
	}
	return out, rows.Err()
}

// KindCounts counts events per kind matching q.
func (s *Store) KindCounts(ctx context.Context, q module.EventQuery) (map[string]int, error) {
	where, args := eventWhere(q)
	rows, err := s.db.QueryContext(ctx, `SELECT kind, COUNT(*) FROM events WHERE `+where+` GROUP BY kind`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

// RuleHit is how often a rule fired, derived from stored incidents.
type RuleHit struct {
	RuleID string    `json:"rule_id"`
	Hits   int       `json:"hits"`
	Last   time.Time `json:"last"`
}

// RuleHits counts signals per rule in incidents updated since a time.
func (s *Store) RuleHits(ctx context.Context, since time.Time) (map[string]RuleHit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT json_extract(sig.value,'$.rule_id'), COUNT(*), MAX(json_extract(sig.value,'$.time'))
		FROM incidents, json_each(incidents.data,'$.signals') AS sig WHERE incidents.updated>=? GROUP BY 1`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]RuleHit{}
	for rows.Next() {
		var h RuleHit
		var last string
		if err := rows.Scan(&h.RuleID, &h.Hits, &last); err != nil {
			return nil, err
		}
		h.Last, _ = time.Parse(time.RFC3339Nano, last)
		out[h.RuleID] = h
	}
	return out, rows.Err()
}

// IncidentFilter narrows FindIncidents. Zero values match everything.
type IncidentFilter struct {
	Key         string
	Container   string // one of the incident's containers (R7)
	State       model.IncidentState
	MinSeverity model.Severity
	Since       time.Time
	Limit       int
}

// FindIncidents returns the most recently updated incidents matching f.
func (s *Store) FindIncidents(ctx context.Context, f IncidentFilter) ([]model.Incident, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM incidents WHERE (?='' OR key=?) AND (?='' OR state=?) AND severity>=? AND updated>=?
		AND (?='' OR EXISTS (SELECT 1 FROM json_each(data,'$.containers') WHERE value=?))
		ORDER BY updated DESC LIMIT ?`, f.Key, f.Key, string(f.State), string(f.State), int(f.MinSeverity), f.Since.UnixNano(), f.Container, f.Container, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIncidents(rows)
}

// ActionFilter narrows FindActions. Zero values match everything.
type ActionFilter struct {
	Status     model.ActionStatus
	Target     string
	IncidentID string
	Limit      int
}

// FindActions returns the newest actions matching f.
func (s *Store) FindActions(ctx context.Context, f ActionFilter) ([]ActionRow, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	return s.listActions(ctx, `WHERE (?='' OR status=?) AND (?='' OR target=?) AND (?='' OR incident_id=?) ORDER BY created DESC LIMIT ?`,
		string(f.Status), string(f.Status), f.Target, f.Target, f.IncidentID, f.IncidentID, f.Limit)
}

// GetActionRow loads one action with its decision reason and receipt.
func (s *Store) GetActionRow(ctx context.Context, id string) (ActionRow, error) {
	rows, err := s.listActions(ctx, `WHERE id=?`, id)
	if err != nil {
		return ActionRow{}, err
	}
	if len(rows) == 0 {
		return ActionRow{}, ErrNotFound
	}
	return rows[0], nil
}
