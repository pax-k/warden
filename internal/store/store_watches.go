package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// WatchQuery selects the events a watch counts. Empty fields match anything.
type WatchQuery struct {
	Kind  string `json:"kind,omitempty"`
	SrcIP string `json:"src_ip,omitempty"`
	User  string `json:"user,omitempty"`
	Text  string `json:"text,omitempty"`
}

// Watch is a saved "tell me when" query: it fires when at least Threshold
// matching events are seen within Window.
type Watch struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Query     WatchQuery     `json:"query"`
	Window    time.Duration  `json:"window"`
	Threshold int            `json:"threshold"`
	Severity  model.Severity `json:"severity"`
	// Notify also sends a report through the configured notifiers when the
	// watch fires. Only the operator can turn it on.
	Notify    bool       `json:"notify"`
	Enabled   bool       `json:"enabled"`
	By        string     `json:"by"`
	Created   time.Time  `json:"created"`
	LastFired *time.Time `json:"last_fired,omitempty"`
	LastCount int        `json:"last_count"`
	// Expires stops the watch (agent watches have a TTL); nil never expires.
	Expires *time.Time `json:"expires,omitempty"`
	// Tag marks who it belongs to ("agent" for the agent's watches).
	Tag string `json:"tag,omitempty"`
}

const watchCols = `id,name,query,window,threshold,severity,notify,enabled,by,created,last_fired,last_count,expires,tag`

func scanWatch(sc interface{ Scan(...any) error }) (Watch, error) {
	var w Watch
	var q string
	var window, created, fired, expires int64
	var sev int
	if err := sc.Scan(&w.ID, &w.Name, &q, &window, &w.Threshold, &sev, &w.Notify, &w.Enabled, &w.By, &created, &fired, &w.LastCount, &expires, &w.Tag); err != nil {
		return w, err
	}
	if expires > 0 {
		t := time.Unix(0, expires).UTC()
		w.Expires = &t
	}
	_ = json.Unmarshal([]byte(q), &w.Query)
	w.Window, w.Severity, w.Created = time.Duration(window), model.Severity(sev), time.Unix(0, created).UTC()
	if fired > 0 {
		t := time.Unix(0, fired).UTC()
		w.LastFired = &t
	}
	return w, nil
}

// SaveWatch inserts a watch.
func (s *Store) SaveWatch(ctx context.Context, w Watch) error {
	q, _ := json.Marshal(w.Query)
	var expires int64
	if w.Expires != nil {
		expires = w.Expires.UnixNano()
	}
	_, err := s.w.ExecContext(ctx, `INSERT INTO watches(id,name,query,window,threshold,severity,notify,enabled,by,created,expires,tag) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		w.ID, w.Name, string(q), int64(w.Window), w.Threshold, int(w.Severity), w.Notify, w.Enabled, w.By, w.Created.UnixNano(), expires, w.Tag)
	return err
}

// ListWatches returns all watches, newest first.
func (s *Store) ListWatches(ctx context.Context) ([]Watch, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+watchCols+` FROM watches ORDER BY created DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Watch
	for rows.Next() {
		w, err := scanWatch(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// GetWatch loads one watch.
func (s *Store) GetWatch(ctx context.Context, id string) (Watch, error) {
	w, err := scanWatch(s.db.QueryRowContext(ctx, `SELECT `+watchCols+` FROM watches WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrNotFound
	}
	return w, err
}

// SetWatchFlags updates the operator-controlled switches of a watch.
func (s *Store) SetWatchFlags(ctx context.Context, id string, enabled, notify bool) error {
	return s.execOne(ctx, `UPDATE watches SET enabled=?, notify=? WHERE id=?`, enabled, notify, id)
}

// MarkWatch records the latest evaluation; fired is zero when it did not fire.
func (s *Store) MarkWatch(ctx context.Context, id string, count int, fired time.Time) error {
	if fired.IsZero() {
		return s.execOne(ctx, `UPDATE watches SET last_count=? WHERE id=?`, count, id)
	}
	return s.execOne(ctx, `UPDATE watches SET last_count=?, last_fired=? WHERE id=?`, count, fired.UnixNano(), id)
}

// DeleteWatch removes a watch.
func (s *Store) DeleteWatch(ctx context.Context, id string) error {
	return s.execOne(ctx, `DELETE FROM watches WHERE id=?`, id)
}

func (s *Store) execOne(ctx context.Context, q string, args ...any) error {
	res, err := s.w.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
