// Package hub is warden-hub (W1, ADR 0013): one customer's hosts push their
// incidents and actions to it with the exporter.http they already have, and
// it keeps one view of them. It is a separate server of the same binary,
// with its own unprivileged user and its own SQLite file; it sends nothing
// off its host and holds no host's privileges.
package hub

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Scopes a host key may carry.
const (
	ScopeIngest   = "ingest"
	ScopeBansRead = "bans:read"
)

const schema = `
CREATE TABLE IF NOT EXISTS hosts (
  name       TEXT PRIMARY KEY,
  key_hash   TEXT NOT NULL UNIQUE,
  scopes     TEXT NOT NULL,
  created    INTEGER NOT NULL,
  revoked    INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL DEFAULT 0,
  last_seen  INTEGER NOT NULL DEFAULT 0
);
-- Every record id a host sent, so a retried batch stores nothing twice.
CREATE TABLE IF NOT EXISTS seen (
  host TEXT NOT NULL,
  id   TEXT NOT NULL,
  time INTEGER NOT NULL,
  PRIMARY KEY (host, id)
);
CREATE INDEX IF NOT EXISTS seen_time ON seen(host, time);
-- The latest record of each incident and action, per host.
CREATE TABLE IF NOT EXISTS incidents (
  host        TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  time        INTEGER NOT NULL,
  severity_id INTEGER NOT NULL,
  status      TEXT NOT NULL,
  key         TEXT NOT NULL,
  title       TEXT NOT NULL,
  data        TEXT NOT NULL,
  PRIMARY KEY (host, incident_id)
);
CREATE TABLE IF NOT EXISTS actions (
  host        TEXT NOT NULL,
  action_id   TEXT NOT NULL,
  time        INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  target      TEXT NOT NULL,
  status      TEXT NOT NULL,
  ttl_seconds INTEGER NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  incident_id TEXT NOT NULL DEFAULT '',
  data        TEXT NOT NULL,
  proposed_by TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (host, action_id)
);
-- W2: the shared bans each host has been sent, and whether the hub still
-- knows where each host's stream is.
CREATE TABLE IF NOT EXISTS delivered (
  host    TEXT NOT NULL,
  origin  TEXT NOT NULL,
  target  TEXT NOT NULL,
  expires INTEGER NOT NULL,
  PRIMARY KEY (host, origin, target)
);
CREATE TABLE IF NOT EXISTS positions (
  host  TEXT PRIMARY KEY,
  since INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_time ON incidents(time);
CREATE INDEX IF NOT EXISTS actions_ban ON actions(kind, status, time);
`

// Store is hub.db.
type Store struct{ db *sql.DB }

// OpenStore opens or creates hub.db.
func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)", path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; reads are small
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("hub.db: %w", err)
	}
	if err := addColumn(db, "actions", "proposed_by", "TEXT NOT NULL DEFAULT ''"); err != nil {
		db.Close()
		return nil, fmt.Errorf("hub.db: %w", err)
	}
	return &Store{db: db}, nil
}

// addColumn adds a column a hub.db written by an older hub lacks.
func addColumn(db *sql.DB, table, col, def string) error {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return err
		}
		if name == col {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, col, def))
	return err
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

// HashKey is how a key is stored: its SHA-256.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// ErrHostExists is returned when a host already has a live key.
var ErrHostExists = errors.New("host already has a key: revoke it first")

// AddKey creates a host's key and returns it; only its hash is stored.
func (s *Store) AddKey(ctx context.Context, host string, scopes []string, now time.Time) (string, error) {
	if host == "" || strings.ContainsAny(host, " \t\n/") || len(host) > 128 {
		return "", errors.New("host: 1-128 characters, no spaces or slashes")
	}
	for _, sc := range scopes {
		if sc != ScopeIngest && sc != ScopeBansRead {
			return "", fmt.Errorf("scope %q: use %s or %s", sc, ScopeIngest, ScopeBansRead)
		}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	key := "whk_" + hex.EncodeToString(b)
	// A revoked host may get a new key; a live one may not.
	res, err := s.db.ExecContext(ctx, `INSERT INTO hosts(name,key_hash,scopes,created) VALUES (?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET key_hash=excluded.key_hash, scopes=excluded.scopes, created=excluded.created, revoked=0
		WHERE hosts.revoked=1`, host, HashKey(key), strings.Join(scopes, ","), now.UnixNano())
	if err != nil {
		return "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", ErrHostExists
	}
	return key, nil
}

// Host is one host's row.
type Host struct {
	Name      string    `json:"name"`
	Scopes    []string  `json:"scopes"`
	Created   time.Time `json:"created"`
	Revoked   bool      `json:"revoked"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	Incidents int       `json:"open_incidents"`
}

// Hosts lists the hosts with their open incident counts.
func (s *Store) Hosts(ctx context.Context) ([]Host, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,scopes,created,revoked,first_seen,last_seen,
		(SELECT COUNT(*) FROM incidents i WHERE i.host=h.name AND i.status!='closed') FROM hosts h ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		var h Host
		var scopes string
		var created, first, last int64
		var revoked int
		if err := rows.Scan(&h.Name, &scopes, &created, &revoked, &first, &last, &h.Incidents); err != nil {
			return nil, err
		}
		h.Scopes, h.Created, h.Revoked = strings.Split(scopes, ","), time.Unix(0, created).UTC(), revoked == 1
		if first > 0 {
			h.FirstSeen = time.Unix(0, first).UTC()
		}
		if last > 0 {
			h.LastSeen = time.Unix(0, last).UTC()
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// Revoke revokes a host's key; its data stays.
func (s *Store) Revoke(ctx context.Context, host string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE hosts SET revoked=1 WHERE name=? AND revoked=0`, host)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("no live key for host %q", host)
	}
	return nil
}

// ErrBadKey means the key is unknown or revoked.
var ErrBadKey = errors.New("unknown or revoked key")

// Authenticate returns the host a key belongs to, if it has the scope.
func (s *Store) Authenticate(ctx context.Context, key, scope string) (string, error) {
	var host, scopes string
	var revoked int
	err := s.db.QueryRowContext(ctx, `SELECT name,scopes,revoked FROM hosts WHERE key_hash=?`, HashKey(key)).Scan(&host, &scopes, &revoked)
	if errors.Is(err, sql.ErrNoRows) || revoked == 1 {
		return "", ErrBadKey
	}
	if err != nil {
		return "", err
	}
	if !slices.Contains(strings.Split(scopes, ","), scope) {
		return "", fmt.Errorf("key lacks scope %s", scope)
	}
	return host, nil
}
