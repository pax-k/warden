package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// APIKey is an integration key's record; the key itself is never stored.
type APIKey struct {
	Name     string     `json:"name"`
	Scopes   []string   `json:"scopes"`
	Created  time.Time  `json:"created"`
	Revoked  *time.Time `json:"revoked,omitempty"`
	LastUsed *time.Time `json:"last_used,omitempty"`
	Uses     int        `json:"uses"`
}

// ErrKeyExists is returned when a key name is taken (also by a revoked key:
// names are never reused, so the audit trail stays unambiguous).
var ErrKeyExists = errors.New("an integration key with this name exists (names are not reused, even after revoking)")

// CreateKey stores a new key's hash.
func (s *Store) CreateKey(ctx context.Context, name, hash string, scopes []string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO api_keys(name,hash,scopes,created) VALUES (?,?,?,?)`,
		name, hash, strings.Join(scopes, " "), now.UnixNano())
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return ErrKeyExists
	}
	return err
}

func unixPtr(n int64) *time.Time {
	if n == 0 {
		return nil
	}
	t := time.Unix(0, n)
	return &t
}

func scanKey(sc interface{ Scan(...any) error }) (APIKey, error) {
	var k APIKey
	var scopes string
	var created, revoked, last int64
	if err := sc.Scan(&k.Name, &scopes, &created, &revoked, &last, &k.Uses); err != nil {
		return k, err
	}
	k.Scopes = strings.Fields(scopes)
	k.Created, k.Revoked, k.LastUsed = time.Unix(0, created), unixPtr(revoked), unixPtr(last)
	return k, nil
}

// ListKeys returns every key, newest first.
func (s *Store) ListKeys(ctx context.Context) ([]APIKey, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name,scopes,created,revoked,last_used,uses FROM api_keys ORDER BY created DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// KeyByHash finds an active (not revoked) key.
func (s *Store) KeyByHash(ctx context.Context, hash string) (APIKey, error) {
	k, err := scanKey(s.db.QueryRowContext(ctx, `SELECT name,scopes,created,revoked,last_used,uses FROM api_keys WHERE hash=? AND revoked=0`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

// TouchKey records one use of a key.
func (s *Store) TouchKey(ctx context.Context, name string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_keys SET last_used=?, uses=uses+1 WHERE name=?`, now.UnixNano(), name)
	return err
}

// RevokeKey revokes a key at once; it keeps its record.
func (s *Store) RevokeKey(ctx context.Context, name string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `UPDATE api_keys SET revoked=? WHERE name=? AND revoked=0`, now.UnixNano(), name)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
