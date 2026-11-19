package store

import (
	"context"
	"strconv"
	"time"
)

// Retention holds a cutoff per table: rows older than it are deleted. A zero
// time keeps that table whole, which is the default for every table
// (store.retention is opt-in). Raw events have their own window
// (pipeline.retention, see Prune).
type Retention struct {
	Incidents time.Time // closed incidents, by last update
	Actions   time.Time // finished actions, by creation
	Findings  time.Time // audit runs and their findings
	Chat      time.Time // conversations, by last message
	Drafts    time.Time // rejected and retired rule drafts, by decision
	Decisions time.Time // decision-log rows with no operator label
}

// The guards each delete keeps, whatever the window:
//   - incidents: open ones, ones an applied, pending or queued action points
//     to (an active ban), and ones an operator label points to;
//   - actions: applied, pending and queued ones;
//   - findings: the two latest audit runs (a new run is compared to the
//     one before it, and a prune may land between saving and comparing);
//   - drafts: approved ones, whose mode a live rule follows;
//   - decisions: rows with a label; labels themselves are never pruned.
var retentionQueries = []struct {
	table string
	q     string
	at    func(Retention) time.Time
}{
	{"incidents", `DELETE FROM incidents WHERE rowid IN (SELECT rowid FROM incidents i WHERE updated<? AND state<>'open'
		AND NOT EXISTS (SELECT 1 FROM actions a WHERE a.incident_id=i.id AND a.status IN ('applied','pending','queued'))
		AND NOT EXISTS (SELECT 1 FROM decision_labels l WHERE l.incident_id=i.id) LIMIT ?)`,
		func(r Retention) time.Time { return r.Incidents }},
	{"actions", `DELETE FROM actions WHERE rowid IN (SELECT rowid FROM actions WHERE created<? AND status IN ('expired','reverted','rejected','denied','failed','dryrun') LIMIT ?)`,
		func(r Retention) time.Time { return r.Actions }},
	{"findings", `DELETE FROM audit_runs WHERE rowid IN (SELECT rowid FROM audit_runs WHERE time<?
		AND id NOT IN (SELECT id FROM audit_runs ORDER BY time DESC LIMIT 2) LIMIT ?)`,
		func(r Retention) time.Time { return r.Findings }},
	{"chat", `DELETE FROM chat_conversations WHERE rowid IN (SELECT rowid FROM chat_conversations WHERE updated<? LIMIT ?)`,
		func(r Retention) time.Time { return r.Chat }},
	{"drafts", `DELETE FROM rule_drafts WHERE rowid IN (SELECT rowid FROM rule_drafts WHERE status IN ('rejected','retired') AND decided>0 AND decided<? LIMIT ?)`,
		func(r Retention) time.Time { return r.Drafts }},
	{"decisions", `DELETE FROM decision_log WHERE rowid IN (SELECT rowid FROM decision_log d WHERE time<?
		AND NOT EXISTS (SELECT 1 FROM decision_labels l WHERE l.decision_id=d.id) LIMIT ?)`,
		func(r Retention) time.Time { return r.Decisions }},
}

// PruneHistory deletes, in batches, the rows of each table older than its
// cutoff in r, and returns how many went per table. On error it returns
// what was deleted so far.
func (s *Store) PruneHistory(ctx context.Context, r Retention) (map[string]int64, error) {
	out := map[string]int64{}
	for _, rq := range retentionQueries {
		at := rq.at(r)
		if at.IsZero() {
			continue
		}
		n, err := s.deleteBatched(ctx, rq.q, at.UnixNano())
		if n > 0 {
			out[rq.table] = n
		}
		if err != nil {
			return out, err
		}
	}
	return out, nil
}

// Checkpoint copies the WAL into the database and truncates it, so the WAL
// does not keep the size a large prune gave it.
func (s *Store) Checkpoint(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// vacuumStep is how many free pages one incremental_vacuum statement
// returns (8 MiB at the default 4 KiB page), so the event writer, which
// shares the write connection, waits at most one step.
var vacuumStep = 2048

// IncrementalVacuum returns free pages to the disk, a step at a time with a
// pause between steps. It does nothing on a store without incremental
// auto-vacuum (created before T3); `warden store vacuum` converts those.
func (s *Store) IncrementalVacuum(ctx context.Context) error {
	for {
		var free int
		if err := s.w.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return err
		}
		if free == 0 {
			return nil
		}
		before := free
		if _, err := s.w.ExecContext(ctx, `PRAGMA incremental_vacuum(`+strconv.Itoa(vacuumStep)+`)`); err != nil {
			return err
		}
		if err := s.w.QueryRowContext(ctx, `PRAGMA freelist_count`).Scan(&free); err != nil {
			return err
		}
		if free >= before { // not an incremental store: nothing moves
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Vacuum rewrites the database, giving every free page back, and switches it
// to incremental auto-vacuum. It needs about the database's size in free
// space and blocks writes while it runs.
func (s *Store) Vacuum(ctx context.Context) error {
	if _, err := s.w.ExecContext(ctx, `PRAGMA auto_vacuum=INCREMENTAL`); err != nil {
		return err
	}
	if _, err := s.w.ExecContext(ctx, `VACUUM`); err != nil {
		return err
	}
	return s.Checkpoint(ctx)
}

// AutoVacuum reports the store's auto-vacuum mode: none, full or incremental.
func (s *Store) AutoVacuum(ctx context.Context) (string, error) {
	var n int
	if err := s.w.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&n); err != nil {
		return "", err
	}
	switch n {
	case 1:
		return "full", nil
	case 2:
		return "incremental", nil
	default:
		return "none", nil
	}
}
