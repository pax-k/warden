package hub

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"time"
)

// MaxStream bounds each list of one stream answer; the rest comes on the
// next pull (More says so).
const MaxStream = 500

// Shared is a ban one host's operator approved, offered to the others (W2).
type Shared struct {
	Origin     string    `json:"origin"`
	Target     string    `json:"target"`
	Expires    time.Time `json:"expires"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	ActionID   string    `json:"action_id,omitempty"`
}

// StreamAnswer is one pull, in the decisions-stream shape: what is new
// since this host's last pull and what is gone (unbanned or run out at its
// origin). Snapshot marks a fresh start: everything still shared, plus
// what was sent before and is gone since.
type StreamAnswer struct {
	New      []Shared `json:"new"`
	Deleted  []Shared `json:"deleted"`
	Snapshot bool     `json:"snapshot"`
	More     bool     `json:"more"`
}

// Stream answers host's pull. Only bans an operator approved are shared;
// a ban that came from a hub proposal (by hub:…) is never shared again, a
// host never gets its own, and each (origin, target) is offered once while
// it lasts. startup, or a hub that has lost the host's position (a restored
// hub.db), gives a snapshot.
func (s *Store) Stream(ctx context.Context, host string, startup bool, now time.Time) (StreamAnswer, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return StreamAnswer{}, err
	}
	defer tx.Rollback()

	var since int64
	err = tx.QueryRowContext(ctx, `SELECT since FROM positions WHERE host=?`, host).Scan(&since)
	if errors.Is(err, sql.ErrNoRows) {
		startup = true
	} else if err != nil {
		return StreamAnswer{}, err
	}
	ans := StreamAnswer{New: []Shared{}, Deleted: []Shared{}, Snapshot: startup}
	if startup {
		if _, err := tx.ExecContext(ctx, `INSERT INTO positions(host,since) VALUES (?,?) ON CONFLICT(host) DO UPDATE SET since=excluded.since`, host, now.UnixNano()); err != nil {
			return StreamAnswer{}, err
		}
	}

	// What is shared now, one row per (origin, target): the latest expiry,
	// with the approver and action of that row (SQLite's bare columns).
	rows, err := tx.QueryContext(ctx, `SELECT host, target, MAX(time + ttl_seconds*1000), approved_by, action_id FROM actions
		WHERE kind='block_ip' AND status='applied' AND approved_by!='' AND proposed_by NOT LIKE 'hub:%'
		AND host!=? AND time + ttl_seconds*1000 > ?
		GROUP BY host, target ORDER BY host, target`, host, now.UnixMilli())
	if err != nil {
		return StreamAnswer{}, err
	}
	type key struct{ origin, target string }
	shared := map[key]Shared{}
	var order []key
	for rows.Next() {
		var sh Shared
		var exp int64
		if err := rows.Scan(&sh.Origin, &sh.Target, &exp, &sh.ApprovedBy, &sh.ActionID); err != nil {
			rows.Close()
			return StreamAnswer{}, err
		}
		sh.Expires = time.UnixMilli(exp).UTC()
		k := key{sh.Origin, sh.Target}
		shared[k] = sh
		order = append(order, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return StreamAnswer{}, err
	}

	delivered := map[key]int64{}
	drows, err := tx.QueryContext(ctx, `SELECT origin, target, expires FROM delivered WHERE host=?`, host)
	if err != nil {
		return StreamAnswer{}, err
	}
	for drows.Next() {
		var k key
		var exp int64
		if err := drows.Scan(&k.origin, &k.target, &exp); err != nil {
			drows.Close()
			return StreamAnswer{}, err
		}
		delivered[k] = exp
	}
	drows.Close()
	if err := drows.Err(); err != nil {
		return StreamAnswer{}, err
	}

	// A snapshot sends again everything still shared, but what was sent
	// and is gone since is still reported as deleted: the host may have
	// been down when its origin unbanned it.
	if startup {
		for k := range delivered {
			if _, ok := shared[k]; ok {
				delete(delivered, k)
			}
		}
	}
	for _, k := range order {
		if _, ok := delivered[k]; ok {
			continue
		}
		if len(ans.New) == MaxStream {
			ans.More = true
			break
		}
		sh := shared[k]
		ans.New = append(ans.New, sh)
		if _, err := tx.ExecContext(ctx, `INSERT INTO delivered(host,origin,target,expires) VALUES (?,?,?,?)
			ON CONFLICT(host,origin,target) DO UPDATE SET expires=excluded.expires`, host, k.origin, k.target, sh.Expires.UnixMilli()); err != nil {
			return StreamAnswer{}, err
		}
	}
	var gone []key
	for k := range delivered {
		if _, ok := shared[k]; !ok {
			gone = append(gone, k)
		}
	}
	sort.Slice(gone, func(i, j int) bool {
		if gone[i].origin != gone[j].origin {
			return gone[i].origin < gone[j].origin
		}
		return gone[i].target < gone[j].target
	})
	for _, k := range gone {
		if len(ans.Deleted) == MaxStream {
			ans.More = true
			break
		}
		ans.Deleted = append(ans.Deleted, Shared{Origin: k.origin, Target: k.target, Expires: time.UnixMilli(delivered[k]).UTC()})
		if _, err := tx.ExecContext(ctx, `DELETE FROM delivered WHERE host=? AND origin=? AND target=?`, host, k.origin, k.target); err != nil {
			return StreamAnswer{}, err
		}
	}
	return ans, tx.Commit()
}
