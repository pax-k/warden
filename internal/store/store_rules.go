package store

import (
	"context"
	"encoding/json"
	"time"
)

// RuleReload records one load or reload of the rule packs.
type RuleReload struct {
	ID      string          `json:"id"`
	Time    time.Time       `json:"time"`
	Trigger string          `json:"trigger"` // startup, file change, SIGHUP, api, expiry
	OK      bool            `json:"ok"`      // false: the previous rule set was kept
	Error   string          `json:"error,omitempty"`
	Packs   json.RawMessage `json:"packs"` // the packs seen, with version, hash and any error
}

// SaveRuleReload stores a reload record and keeps the newest 500.
func (s *Store) SaveRuleReload(ctx context.Context, r RuleReload) error {
	packs := r.Packs
	if len(packs) == 0 {
		packs = json.RawMessage("[]")
	}
	ok := 0
	if r.OK {
		ok = 1
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO rule_reloads(id,time,trigger,ok,error,packs) VALUES (?,?,?,?,?,?)`,
		r.ID, r.Time.UnixNano(), r.Trigger, ok, r.Error, string(packs)); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM rule_reloads WHERE id NOT IN (SELECT id FROM rule_reloads ORDER BY time DESC LIMIT 500)`)
	return err
}

// RuleReloads returns the newest reload records first.
func (s *Store) RuleReloads(ctx context.Context, limit int) ([]RuleReload, error) {
	if limit <= 0 || limit > 500 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,time,trigger,ok,error,packs FROM rule_reloads ORDER BY time DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuleReload
	for rows.Next() {
		var r RuleReload
		var ts int64
		var ok int
		var packs string
		if err := rows.Scan(&r.ID, &ts, &r.Trigger, &ok, &r.Error, &packs); err != nil {
			return nil, err
		}
		r.Time, r.OK, r.Packs = time.Unix(0, ts).UTC(), ok == 1, json.RawMessage(packs)
		out = append(out, r)
	}
	return out, rows.Err()
}
