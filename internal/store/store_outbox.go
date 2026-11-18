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

// AppendOutbox records a change for exporters. With a ref (an incident id),
// earlier rows of the same kind and ref are replaced: exporters get the
// latest state, and an exporter that is down does not pile up every copy.
// Replacing an unsent row is safe because the new row has a higher seq.
func (s *Store) AppendOutbox(ctx context.Context, kind, ref string, at time.Time, data []byte) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if ref != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM outbox WHERE kind=? AND ref=?`, kind, ref); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO outbox(time,kind,data,ref) VALUES (?,?,?,?)`, at.UnixNano(), kind, string(data), ref); err != nil {
		return err
	}
	return tx.Commit()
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
	_, err = s.deleteBatched(ctx, `DELETE FROM outbox WHERE rowid IN (SELECT rowid FROM outbox WHERE seq <= ? OR time < ? LIMIT ?)`, seq, before.UnixNano())
	return lost, err
}
