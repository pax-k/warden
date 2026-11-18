package store

import (
	"context"
	"time"
)

// OutboxRow is one change waiting for exporters.
type OutboxRow struct {
	Seq  int64
	Time time.Time
	Kind string
	Data []byte
}

// AppendOutbox records a change for exporters.
func (s *Store) AppendOutbox(ctx context.Context, kind string, at time.Time, data []byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO outbox(time,kind,data) VALUES (?,?,?)`, at.UnixNano(), kind, string(data))
	return err
}

// OutboxAfter returns up to limit rows after seq, oldest first.
func (s *Store) OutboxAfter(ctx context.Context, seq int64, limit int) ([]OutboxRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq,time,kind,data FROM outbox WHERE seq > ? ORDER BY seq LIMIT ?`, seq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxRow
	for rows.Next() {
		var r OutboxRow
		var t int64
		var data string
		if err := rows.Scan(&r.Seq, &t, &r.Kind, &data); err != nil {
			return nil, err
		}
		r.Time, r.Data = time.Unix(0, t), []byte(data)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneOutbox deletes rows up to seq, and rows older than before whatever
// their seq (an exporter that is down for a week loses them). It returns how
// many old rows no exporter had sent yet.
func (s *Store) PruneOutbox(ctx context.Context, seq int64, before time.Time) (lost int64, err error) {
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM outbox WHERE seq > ? AND time < ?`, seq, before.UnixNano()).Scan(&lost); err != nil {
		return 0, err
	}
	_, err = s.db.ExecContext(ctx, `DELETE FROM outbox WHERE seq <= ? OR time < ?`, seq, before.UnixNano())
	return lost, err
}
