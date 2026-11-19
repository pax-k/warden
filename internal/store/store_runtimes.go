package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// maxRuntimes bounds one inventory (a host with thousands of workers keeps
// the first ones; the auditor dedups by unit first).
const maxRuntimes = 1000

// SaveRuntimes replaces the runtime inventory with rs, taken at at.
func (s *Store) SaveRuntimes(ctx context.Context, at time.Time, rs []model.Runtime) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM runtime_inventory`); err != nil {
		return err
	}
	for i, r := range rs {
		if i == maxRuntimes {
			break
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO runtime_inventory(pid,kind,time,data) VALUES (?,?,?,?)`, r.PID, r.Kind, at.UnixNano(), string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// LatestRuntimes returns the stored inventory and when it was taken (zero
// when there is none), stale ones first, then by kind and pid.
func (s *Store) LatestRuntimes(ctx context.Context) (time.Time, []model.Runtime, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT time,data FROM runtime_inventory ORDER BY kind, pid`)
	if err != nil {
		return time.Time{}, nil, err
	}
	defer rows.Close()
	var at time.Time
	out := []model.Runtime{}
	var stale []model.Runtime
	for rows.Next() {
		var ts int64
		var data string
		if err := rows.Scan(&ts, &data); err != nil {
			return time.Time{}, nil, err
		}
		at = time.Unix(0, ts).UTC()
		var r model.Runtime
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return time.Time{}, nil, err
		}
		if r.Stale {
			stale = append(stale, r)
		} else {
			out = append(out, r)
		}
	}
	return at, append(append([]model.Runtime{}, stale...), out...), rows.Err()
}
