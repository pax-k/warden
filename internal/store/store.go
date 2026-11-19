// Package store persists events, incidents, actions, findings and module state
// in SQLite (pure Go, no cgo).
package store

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

//go:embed migrations/*.sql
var migrations embed.FS

// ErrNotFound is returned for missing rows.
var ErrNotFound = errors.New("not found")

// Store is safe for concurrent use. Events are written asynchronously in
// batches by a single writer goroutine; everything else is written directly.
type Store struct {
	// db serves reads; w is a single connection that every write goes
	// through. SQLite allows one writer at a time anyway, and with a shared
	// pool long readers (evidence scans, simulations, dashboard histograms)
	// could take every connection and leave the hot path waiting.
	db       *sql.DB
	w        *sql.DB
	evCh     chan model.Event
	lossless bool
	dropped  atomic.Uint64
	// writeErrors counts failed event batches (after one retry).
	writeErrors atomic.Uint64
	wg          sync.WaitGroup
	flushReq    chan chan struct{}
	stopped     chan struct{} // closed when the writer has exited

	countsMu sync.Mutex
	counts   map[string]int
	countsAt time.Time

	path string // the database file; the WAL is path+"-wal"
}

// Options for Open.
type Options struct {
	// Lossless makes AppendEvent block instead of dropping when the writer is
	// behind (used by replay).
	Lossless bool
}

// Open opens (creating if needed) the database at path and runs migrations.
func Open(path string, opt Options) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)", path)
	w, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		w.Close()
		return nil, err
	}
	db.SetMaxOpenConns(4)
	s := &Store{db: db, w: w, evCh: make(chan model.Event, 4096), lossless: opt.Lossless, flushReq: make(chan chan struct{}), stopped: make(chan struct{}), path: path}
	if err := s.migrate(); err != nil {
		db.Close()
		w.Close()
		return nil, err
	}
	s.wg.Add(1)
	go s.writer()
	return s, nil
}

func (s *Store) migrate() error {
	if _, err := s.w.Exec(`CREATE TABLE IF NOT EXISTS schema_version (v INTEGER NOT NULL)`); err != nil {
		return err
	}
	var cur int
	_ = s.w.QueryRow(`SELECT COALESCE(MAX(v),0) FROM schema_version`).Scan(&cur)
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	for i, e := range entries { // sorted by name: 0001_x.sql, 0002_y.sql …
		v := i + 1
		if v <= cur {
			continue
		}
		b, err := migrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		tx, err := s.w.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(b)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", e.Name(), err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_version(v) VALUES (?)`, v); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// Close flushes pending events and closes the database.
func (s *Store) Close() error {
	close(s.evCh)
	s.wg.Wait()
	return errors.Join(s.db.Close(), s.w.Close())
}

// Dropped returns how many events were dropped because the writer was behind
// or a batch could not be written.
func (s *Store) Dropped() uint64 { return s.dropped.Load() }

// WriteErrors counts event batches that failed to write even after a retry.
func (s *Store) WriteErrors() uint64 { return s.writeErrors.Load() }

// Size is the bytes on disk of the database and its WAL. Files that don't
// exist (an in-memory database, a WAL not yet created) count as zero.
func (s *Store) Size() int64 {
	var n int64
	for _, p := range []string{s.path, s.path + "-wal"} {
		if st, err := os.Stat(p); err == nil {
			n += st.Size()
		}
	}
	return n
}

// Dir is the directory that holds the database, for free-space checks.
func (s *Store) Dir() string { return filepath.Dir(s.path) }

// AppendEvent queues an event for batched insertion.
func (s *Store) AppendEvent(e model.Event) {
	if s.lossless {
		s.evCh <- e
		return
	}
	select {
	case s.evCh <- e:
	default:
		s.dropped.Add(1)
	}
}

// Flush waits until all queued events are written.
func (s *Store) Flush() {
	done := make(chan struct{})
	select {
	case s.flushReq <- done:
		<-done
	case <-s.stopped: // closed: nothing left to flush
	}
}

func (s *Store) writer() {
	defer s.wg.Done()
	defer close(s.stopped)
	const maxBatch = 512
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	batch := make([]model.Event, 0, maxBatch)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.insertEvents(batch); err != nil {
			// One retry: a write lock held briefly elsewhere is the usual
			// cause. Then count the batch as lost.
			time.Sleep(100 * time.Millisecond)
			if err := s.insertEvents(batch); err != nil {
				s.writeErrors.Add(1)
				s.dropped.Add(uint64(len(batch)))
			}
		}
		batch = batch[:0]
	}
	for {
		select {
		case e, ok := <-s.evCh:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) >= maxBatch {
				flush()
			}
		case <-tick.C:
			flush()
		case done := <-s.flushReq:
			// drain whatever is queued right now
		drain:
			for {
				select {
				case e, ok := <-s.evCh:
					if !ok {
						break drain
					}
					batch = append(batch, e)
				default:
					break drain
				}
			}
			flush()
			close(done)
		}
	}
}

func (s *Store) insertEvents(evs []model.Event) error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT OR IGNORE INTO events(id,time,source,kind,src_ip,user,fields,raw) VALUES (?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer st.Close()
	for _, e := range evs {
		f, _ := json.Marshal(e.Fields)
		ip := ""
		if e.SrcIP.IsValid() {
			ip = e.SrcIP.String()
		}
		if _, err := st.Exec(e.ID, e.Time.UnixNano(), e.Source, e.Kind, ip, e.User, string(f), e.Raw); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// QueryEvents implements part of module.Toolbox. Newest first.
func (s *Store) QueryEvents(ctx context.Context, q module.EventQuery) ([]model.Event, error) {
	limit := q.Limit
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	where, args := eventWhere(q)
	if q.Cursor != "" {
		ts, id, err := parseCursor(q.Cursor)
		if err != nil {
			return nil, err
		}
		where += ` AND (time<? OR (time=? AND id<?))`
		args = append(args, ts, ts, id)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,source,kind,src_ip,user,fields,raw FROM events WHERE `+where+
		` ORDER BY time DESC, id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

// eventWhere builds the filter from the fields that are set. The old
// "(?=” OR src_ip=?)" form kept SQLite from using the src_ip and kind
// indexes, so every lookup for one address scanned the whole time range.
func eventWhere(q module.EventQuery) (string, []any) {
	where := `time>=?`
	args := []any{q.Since.UnixNano()}
	for _, f := range []struct{ col, val string }{{"src_ip", q.SrcIP}, {"user", q.User}, {"kind", q.Kind}, {"source", q.Source}} {
		if f.val != "" {
			where += ` AND ` + f.col + `=?`
			args = append(args, f.val)
		}
	}
	if !q.Until.IsZero() {
		where += ` AND time<?`
		args = append(args, q.Until.UnixNano())
	}
	if q.Text != "" {
		where += ` AND raw LIKE ? ESCAPE '\'`
		args = append(args, "%"+likeEscape(q.Text)+"%")
	}
	return where, args
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// EventCursor is the paging cursor for an event row.
func EventCursor(e model.Event) string { return fmt.Sprintf("%d:%s", e.Time.UnixNano(), e.ID) }

func parseCursor(c string) (int64, string, error) {
	ts, id, ok := strings.Cut(c, ":")
	n, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil {
		return 0, "", fmt.Errorf("bad cursor %q", c)
	}
	return n, id, nil
}

func scanEvents(rows *sql.Rows) ([]model.Event, error) {
	var out []model.Event
	for rows.Next() {
		e, err := scanOne(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func scanOne(rows *sql.Rows) (model.Event, error) {
	var e model.Event
	var ts int64
	var ip, fields string
	if err := rows.Scan(&e.ID, &ts, &e.Source, &e.Kind, &ip, &e.User, &fields, &e.Raw); err != nil {
		return e, err
	}
	e.Time = time.Unix(0, ts).UTC()
	e.SrcIP, _ = netip.ParseAddr(ip)
	_ = json.Unmarshal([]byte(fields), &e.Fields)
	return e, nil
}

// SaveIncident upserts an incident.
func (s *Store) SaveIncident(ctx context.Context, inc *model.Incident) error {
	b, err := json.Marshal(inc)
	if err != nil {
		return err
	}
	_, err = s.w.ExecContext(ctx, `INSERT INTO incidents(id,key,opened,updated,severity,state,data) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET updated=excluded.updated, severity=excluded.severity, state=excluded.state, data=excluded.data`,
		inc.ID, inc.Key, inc.Opened.UnixNano(), inc.Updated.UnixNano(), int(inc.Severity), string(inc.State), string(b))
	return err
}

// GetIncident loads one incident.
func (s *Store) GetIncident(ctx context.Context, id string) (*model.Incident, error) {
	var data string
	err := s.db.QueryRowContext(ctx, `SELECT data FROM incidents WHERE id=?`, id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	inc := &model.Incident{}
	return inc, json.Unmarshal([]byte(data), inc)
}

// ListIncidents returns the newest incidents, optionally filtered by key and
// updated since a time.
func (s *Store) ListIncidents(ctx context.Context, key string, since time.Time, limit int) ([]model.Incident, error) {
	if limit <= 0 {
		limit = 50
	}
	q, args := `SELECT data FROM incidents WHERE updated>=?`, []any{since.UnixNano()}
	if key != "" { // only then, so incidents_key(key, updated) is used
		q += ` AND key=?`
		args = append(args, key)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY updated DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanIncidents(rows)
}

func scanIncidents(rows *sql.Rows) ([]model.Incident, error) {
	var out []model.Incident
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var inc model.Incident
		if err := json.Unmarshal([]byte(data), &inc); err != nil {
			return nil, err
		}
		out = append(out, inc)
	}
	return out, rows.Err()
}

// PastIncidents implements part of module.Toolbox.
func (s *Store) PastIncidents(ctx context.Context, key string, limit int) ([]model.Incident, error) {
	return s.ListIncidents(ctx, key, time.Time{}, limit)
}

// CountPastIncidents counts incidents with key other than exclude, up to
// limit, without decoding them.
func (s *Store) CountPastIncidents(ctx context.Context, key, exclude string, limit int) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM (SELECT 1 FROM incidents WHERE key=? AND id<>? LIMIT ?)`, key, exclude, limit).Scan(&n)
	return n, err
}

// SaveAction inserts or updates an action, with an optional receipt.
func (s *Store) SaveAction(ctx context.Context, a model.Action, decisionReason string, r *model.Receipt) error {
	var rec []byte
	var expires int64
	if r != nil {
		rc := *r
		if rc.Set != nil { // the prefixes live in feed_sets, once per hash
			set := *rc.Set
			set.Prefixes = nil
			rc.Set = &set
		}
		rec, _ = json.Marshal(rc)
		expires = r.Expires.UnixNano()
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO actions(id,incident_id,kind,target,ttl,reason,by,status,created,decision,receipt,expires)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, ttl=excluded.ttl,
			decision=CASE WHEN excluded.decision<>'' THEN excluded.decision ELSE actions.decision END,
			receipt=COALESCE(excluded.receipt, actions.receipt),
			expires=CASE WHEN excluded.expires>0 THEN excluded.expires ELSE actions.expires END`,
		a.ID, a.IncidentID, string(a.Kind), a.Target, int64(a.TTL), a.Reason, a.By, string(a.Status), a.Created.UnixNano(),
		decisionReason, nullable(rec), expires)
	return err
}

func nullable(b []byte) any {
	if b == nil {
		return nil
	}
	return string(b)
}

// GetAction loads one action and its receipt (if any).
func (s *Store) GetAction(ctx context.Context, id string) (model.Action, *model.Receipt, error) {
	rows, err := s.listActions(ctx, `WHERE id=?`, id)
	if err != nil {
		return model.Action{}, nil, err
	}
	if len(rows) == 0 {
		return model.Action{}, nil, ErrNotFound
	}
	return rows[0].Action, rows[0].Receipt, nil
}

// ActionRow is an action with its receipt and decision reason.
type ActionRow struct {
	model.Action `tstype:",extends"`
	Decision     string         `json:"decision"`
	Receipt      *model.Receipt `json:"receipt,omitempty"`
}

// ListActions returns actions filtered by status ("" for all), newest first.
func (s *Store) ListActions(ctx context.Context, status model.ActionStatus, limit int) ([]ActionRow, error) {
	if limit <= 0 {
		limit = 100
	}
	return s.listActions(ctx, `WHERE (?='' OR status=?) ORDER BY created DESC LIMIT ?`, string(status), string(status), limit)
}

// ActionsSince returns every action with status created at or after since,
// oldest first. Unlike ListActions it has no row limit, so callers must bound
// the result with since.
func (s *Store) ActionsSince(ctx context.Context, status model.ActionStatus, since time.Time) ([]ActionRow, error) {
	return s.listActions(ctx, `WHERE status=? AND created>=? ORDER BY created`, string(status), since.UnixNano())
}

// ActionsFor returns every action of kind on target with status, oldest first.
func (s *Store) ActionsFor(ctx context.Context, kind model.ActionKind, target string, status model.ActionStatus) ([]ActionRow, error) {
	return s.listActions(ctx, `WHERE kind=? AND target=? AND status=? ORDER BY created`, string(kind), target, string(status))
}

// ActionsBetween returns the newest actions created in [since, until], at
// most limit, plus how many there are in total.
func (s *Store) ActionsBetween(ctx context.Context, since, until time.Time, limit int) ([]ActionRow, int, error) {
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM actions WHERE created>=? AND created<=?`,
		since.UnixNano(), until.UnixNano()).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 {
		return nil, 0, nil
	}
	rows, err := s.listActions(ctx, `WHERE created>=? AND created<=? ORDER BY created DESC LIMIT ?`,
		since.UnixNano(), until.UnixNano(), limit)
	return rows, total, err
}

// IncidentSeverities counts incidents updated at or after since, by severity.
func (s *Store) IncidentSeverities(ctx context.Context, since time.Time) (map[model.Severity]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT severity, COUNT(*) FROM incidents WHERE updated>=? GROUP BY severity`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[model.Severity]int{}
	for rows.Next() {
		var sev, n int
		if err := rows.Scan(&sev, &n); err != nil {
			return nil, err
		}
		out[model.Severity(sev)] = n
	}
	return out, rows.Err()
}

// ActiveReceipts returns receipts of applied actions that have not expired.
func (s *Store) ActiveReceipts(ctx context.Context, now time.Time) ([]model.Receipt, error) {
	rows, err := s.listActions(ctx, `WHERE status=? AND expires>? ORDER BY created`, string(model.ActionApplied), now.UnixNano())
	if err != nil {
		return nil, err
	}
	out := make([]model.Receipt, 0, len(rows))
	for _, r := range rows {
		if r.Receipt != nil {
			out = append(out, *r.Receipt)
		}
	}
	return out, nil
}

// ActiveBans implements part of module.Toolbox.
func (s *Store) ActiveBans(ctx context.Context) ([]model.Receipt, error) {
	return s.ActiveReceipts(ctx, time.Now())
}

// ExpireActions marks applied actions past their expiry as expired.
func (s *Store) ExpireActions(ctx context.Context, now time.Time) (int64, error) {
	res, err := s.w.ExecContext(ctx, `UPDATE actions SET status=? WHERE status=? AND expires>0 AND expires<=?`,
		string(model.ActionExpired), string(model.ActionApplied), now.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) listActions(ctx context.Context, where string, args ...any) ([]ActionRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,incident_id,kind,target,ttl,reason,by,status,created,decision,receipt FROM actions `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActionRow
	for rows.Next() {
		var r ActionRow
		var kind, status string
		var ttl, created int64
		var rec sql.NullString
		if err := rows.Scan(&r.ID, &r.IncidentID, &kind, &r.Target, &ttl, &r.Reason, &r.By, &status, &created, &r.Decision, &rec); err != nil {
			return nil, err
		}
		r.Kind, r.Status, r.TTL, r.Created = model.ActionKind(kind), model.ActionStatus(status), time.Duration(ttl), time.Unix(0, created).UTC()
		if rec.Valid {
			r.Receipt = &model.Receipt{}
			_ = json.Unmarshal([]byte(rec.String), r.Receipt)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Offenses counts previous enforced actions (applied, later expired or
// reverted) of kind on target. With includeDryRun, dry-run decisions count too
// (so dry-run mode previews realistic escalation).
func (s *Store) Offenses(ctx context.Context, kind model.ActionKind, target string, includeDryRun bool) (int, error) {
	statuses := []any{string(model.ActionApplied), string(model.ActionExpired), string(model.ActionReverted)}
	if includeDryRun {
		statuses = append(statuses, string(model.ActionDryRun))
	}
	q := `SELECT COUNT(*) FROM actions WHERE kind=? AND target=? AND status IN (?` + strings.Repeat(",?", len(statuses)-1) + `)`
	var n int
	err := s.db.QueryRowContext(ctx, q, append([]any{string(kind), target}, statuses...)...).Scan(&n)
	return n, err
}

func (s *Store) RecentAutoActions(ctx context.Context, since time.Time) (int, error) {
	var n int
	// INDEXED BY: the planner otherwise walks actions_status, i.e. every
	// applied, expired or reverted action ever stored.
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM actions INDEXED BY actions_created WHERE created>=? AND status IN (?,?,?)`,
		since.UnixNano(), string(model.ActionApplied), string(model.ActionExpired), string(model.ActionReverted)).Scan(&n)
	return n, err
}

// SaveFindings stores one audit run.
func (s *Store) SaveFindings(ctx context.Context, runID string, at time.Time, fs []model.Finding) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO audit_runs(id,time) VALUES (?,?)`, runID, at.UnixNano()); err != nil {
		tx.Rollback()
		return err
	}
	for _, f := range fs {
		if _, err := tx.Exec(`INSERT INTO findings(run_id,auditor,check_id,severity,title,detail,remediation) VALUES (?,?,?,?,?,?,?)`,
			runID, f.Auditor, f.CheckID, int(f.Severity), f.Title, f.Detail, f.Remediation); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// LatestFindings returns the findings of the most recent audit run (excluding
// skipRun, so callers can compare against the previous run).
func (s *Store) LatestFindings(ctx context.Context, skipRun string) (string, []model.Finding, error) {
	var runID string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM audit_runs WHERE id<>? ORDER BY time DESC LIMIT 1`, skipRun).Scan(&runID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT auditor,check_id,severity,title,detail,remediation FROM findings WHERE run_id=? ORDER BY severity DESC, auditor, check_id`, runID)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var out []model.Finding
	for rows.Next() {
		var f model.Finding
		var sev int
		if err := rows.Scan(&f.Auditor, &f.CheckID, &sev, &f.Title, &f.Detail, &f.Remediation); err != nil {
			return "", nil, err
		}
		f.Severity = model.Severity(sev)
		out = append(out, f)
	}
	return runID, out, rows.Err()
}

// GetState implements module.StateStore.
func (s *Store) GetState(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM kv WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetState implements module.StateStore.
func (s *Store) SetState(ctx context.Context, key, value string) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO kv(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, key, value)
	return err
}

// pruneBatch rows are deleted per statement, so a prune never holds the
// write lock long enough for other writes to time out (busy_timeout) and be
// lost.
const pruneBatch = 5000

// deleteBatched runs a "DELETE ... WHERE rowid IN (SELECT rowid ... LIMIT ?)"
// until it deletes fewer than pruneBatch rows, yielding between batches.
func (s *Store) deleteBatched(ctx context.Context, q string, args ...any) (int64, error) {
	var total int64
	for {
		res, err := s.w.ExecContext(ctx, q, append(args, pruneBatch)...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < pruneBatch {
			return total, nil
		}
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Prune deletes events older than before, in batches. Incidents and actions
// are kept (see PruneHistory).
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	return s.deleteBatched(ctx, `DELETE FROM events WHERE rowid IN (SELECT rowid FROM events WHERE time<? LIMIT ?)`, before.UnixNano())
}

// PruneHistory deletes closed incidents updated before incidentsBefore and
// finished actions (expired, reverted, rejected, denied, failed, dry-run)
// created before actionsBefore. A zero time keeps everything (the default:
// store.retention.incidents and store.retention.actions are opt-in).
// Applied and pending actions are never deleted.
func (s *Store) PruneHistory(ctx context.Context, incidentsBefore, actionsBefore time.Time) (int64, error) {
	var total int64
	if !incidentsBefore.IsZero() {
		n, err := s.deleteBatched(ctx, `DELETE FROM incidents WHERE rowid IN (SELECT rowid FROM incidents WHERE updated<? AND state<>'open' LIMIT ?)`, incidentsBefore.UnixNano())
		total += n
		if err != nil {
			return total, err
		}
	}
	if !actionsBefore.IsZero() {
		n, err := s.deleteBatched(ctx, `DELETE FROM actions WHERE rowid IN (SELECT rowid FROM actions WHERE created<? AND status IN ('expired','reverted','rejected','denied','failed','dryrun') LIMIT ?)`, actionsBefore.UnixNano())
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// Optimize lets SQLite refresh its query planner statistics (run daily).
func (s *Store) Optimize(ctx context.Context) error {
	_, err := s.w.ExecContext(ctx, `PRAGMA optimize`)
	return err
}

// countsTTL: the full-table totals are cached; they cost a scan each.
const countsTTL = 30 * time.Second

// Counts returns simple totals for status output. Bans past their expiry at
// now are not counted even if housekeeping has not swept them yet. The
// events and incidents totals are up to countsTTL old.
func (s *Store) Counts(ctx context.Context, now time.Time) (map[string]int, error) {
	out := map[string]int{}
	s.countsMu.Lock()
	cached := s.counts != nil && time.Since(s.countsAt) < countsTTL
	if cached {
		for k, v := range s.counts {
			out[k] = v
		}
	}
	s.countsMu.Unlock()
	queries := map[string]string{
		"incidents_open":  `SELECT COUNT(*) FROM incidents WHERE state='open'`,
		"actions_pending": `SELECT COUNT(*) FROM actions WHERE status='pending'`,
		"bans_active":     `SELECT COUNT(*) FROM actions WHERE status='applied' AND (expires=0 OR expires>?1)`,
	}
	if !cached {
		queries["events"] = `SELECT COUNT(*) FROM events`
		queries["incidents"] = `SELECT COUNT(*) FROM incidents`
	}
	for name, q := range queries {
		var n int
		if err := s.db.QueryRowContext(ctx, q, now.UnixNano()).Scan(&n); err != nil {
			return nil, err
		}
		out[name] = n
	}
	if !cached {
		s.countsMu.Lock()
		s.counts, s.countsAt = map[string]int{"events": out["events"], "incidents": out["incidents"]}, time.Now()
		s.countsMu.Unlock()
	}
	return out, nil
}
