package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"
)

// SaveFeedSet stores a feed set's prefixes under its hash (idempotent).
func (s *Store) SaveFeedSet(ctx context.Context, list, hash string, prefixes []string, now time.Time) error {
	_, err := s.w.ExecContext(ctx, `INSERT INTO feed_sets(list,hash,count,prefixes,created) VALUES (?,?,?,?,?)
		ON CONFLICT(list,hash) DO NOTHING`, list, hash, len(prefixes), strings.Join(prefixes, "\n"), now.UnixNano())
	return err
}

// FeedSet loads a stored feed set's prefixes.
func (s *Store) FeedSet(ctx context.Context, list, hash string) ([]string, error) {
	var text string
	err := s.db.QueryRowContext(ctx, `SELECT prefixes FROM feed_sets WHERE list=? AND hash=?`, list, hash).Scan(&text)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if text == "" {
		return nil, nil
	}
	return strings.Split(text, "\n"), nil
}

// PruneFeedSets deletes stored sets older than before, except the hashes in
// keep (list -> hashes still referenced by active actions).
func (s *Store) PruneFeedSets(ctx context.Context, before time.Time, keep map[string]map[string]bool) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT list, hash FROM feed_sets WHERE created < ?`, before.UnixNano())
	if err != nil {
		return 0, err
	}
	var drop [][2]string
	for rows.Next() {
		var l, h string
		if err := rows.Scan(&l, &h); err != nil {
			rows.Close()
			return 0, err
		}
		if !keep[l][h] {
			drop = append(drop, [2]string{l, h})
		}
	}
	rows.Close()
	for _, d := range drop {
		if _, err := s.w.ExecContext(ctx, `DELETE FROM feed_sets WHERE list=? AND hash=?`, d[0], d[1]); err != nil {
			return 0, err
		}
	}
	return len(drop), nil
}

// SourceCounts counts stored events per source address since t (for a feed
// in monitor mode: "would have dropped N").
func (s *Store) SourceCounts(ctx context.Context, since time.Time) (map[netip.Addr]int, error) {
	// INDEXED BY events_time: otherwise SQLite walks the whole events_src_ip
	// index (every retained event) to group by address.
	rows, err := s.db.QueryContext(ctx, `SELECT src_ip, COUNT(*) FROM events INDEXED BY events_time WHERE time >= ? AND src_ip <> '' GROUP BY src_ip`, since.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[netip.Addr]int{}
	for rows.Next() {
		var ip string
		var n int
		if err := rows.Scan(&ip, &n); err != nil {
			return nil, err
		}
		if a, err := netip.ParseAddr(ip); err == nil {
			out[a.Unmap()] += n
		}
	}
	return out, rows.Err()
}
