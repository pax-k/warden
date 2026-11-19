package hub

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Ingest limits. Kept here, not in config: they bound what one host can
// make the hub store.
const (
	MaxBody = 4 << 20  // bytes per request
	MaxLine = 64 << 10 // bytes per record
)

// SeenFor is how long record ids are kept for dedup: far longer than any
// outbox keeps retrying a batch.
const SeenFor = 7 * 24 * time.Hour

// Result counts one batch.
type Result struct {
	Stored     int `json:"stored"`
	Duplicates int `json:"duplicates"`
	Dropped    int `json:"dropped"` // records of another class (findings, ...)
}

// ErrMalformed marks a batch the hub refuses whole (400).
var ErrMalformed = errors.New("malformed batch")

// record is the part of an exported OCSF record the hub reads.
type record struct {
	ClassUID   int    `json:"class_uid"`
	Time       int64  `json:"time"`
	SeverityID int    `json:"severity_id"`
	Status     string `json:"status"`
	Message    string `json:"message"`
	Metadata   struct {
		UID string `json:"uid"`
	} `json:"metadata"`
	FindingInfo struct {
		UID   string `json:"uid"`
		Title string `json:"title"`
	} `json:"finding_info"`
	Unmapped struct {
		Key        string `json:"key"`
		ActionID   string `json:"action_id"`
		Kind       string `json:"kind"`
		Target     string `json:"target"`
		TTLSeconds int64  `json:"ttl_seconds"`
		ApprovedBy string `json:"approved_by"`
		IncidentID string `json:"incident_id"`
		By         string `json:"by"`
	} `json:"unmapped"`
}

// Ingest stores a json_lines batch from exporter.http as host. The host
// comes from the key: any host named inside a record is ignored. A
// malformed or oversize line refuses the whole batch, so the host's outbox
// retries it unchanged and nothing is half-stored.
func (s *Store) Ingest(ctx context.Context, host string, body io.Reader, now time.Time) (Result, error) {
	var recs []record
	var raws [][]byte
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64<<10), MaxLine)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			return Result{}, fmt.Errorf("%w: line %d: %v", ErrMalformed, n, err)
		}
		if r.Metadata.UID == "" {
			return Result{}, fmt.Errorf("%w: line %d: no metadata.uid", ErrMalformed, n)
		}
		recs = append(recs, r)
		raws = append(raws, append([]byte(nil), line...))
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return Result{}, fmt.Errorf("%w: line %d is over %d bytes", ErrMalformed, n+1, MaxLine)
		}
		return Result{}, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Result{}, err
	}
	defer tx.Rollback()
	var res Result
	for i, r := range recs {
		switch r.ClassUID {
		case 2004, 7003: // incidents and actions; the rest is not the hub's
		default:
			res.Dropped++
			continue
		}
		ins, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO seen(host,id,time) VALUES (?,?,?)`, host, r.Metadata.UID, now.UnixNano())
		if err != nil {
			return Result{}, err
		}
		if k, _ := ins.RowsAffected(); k == 0 {
			res.Duplicates++
			continue
		}
		data := string(raws[i])
		if r.ClassUID == 2004 {
			id := r.FindingInfo.UID
			if id == "" {
				return Result{}, fmt.Errorf("%w: incident without finding_info.uid", ErrMalformed)
			}
			key := r.Unmapped.Key
			if key == "" {
				key = r.Message
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO incidents(host,incident_id,time,severity_id,status,key,title,data) VALUES (?,?,?,?,?,?,?,?)
				ON CONFLICT(host,incident_id) DO UPDATE SET time=excluded.time, severity_id=excluded.severity_id, status=excluded.status,
				key=excluded.key, title=excluded.title, data=excluded.data WHERE excluded.time >= incidents.time`,
				host, id, r.Time, r.SeverityID, r.Status, key, r.FindingInfo.Title, data)
		} else {
			if r.Unmapped.ActionID == "" {
				return Result{}, fmt.Errorf("%w: action without unmapped.action_id", ErrMalformed)
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO actions(host,action_id,time,kind,target,status,ttl_seconds,approved_by,incident_id,data,proposed_by) VALUES (?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(host,action_id) DO UPDATE SET time=excluded.time, status=excluded.status, ttl_seconds=excluded.ttl_seconds,
				approved_by=excluded.approved_by, data=excluded.data, proposed_by=excluded.proposed_by WHERE excluded.time >= actions.time`,
				host, r.Unmapped.ActionID, r.Time, r.Unmapped.Kind, r.Unmapped.Target, r.Status, r.Unmapped.TTLSeconds, r.Unmapped.ApprovedBy, r.Unmapped.IncidentID, data, r.Unmapped.By)
		}
		if err != nil {
			return Result{}, err
		}
		res.Stored++
	}
	// Record ids are kept only as long as an outbox could still retry them.
	if _, err := tx.ExecContext(ctx, `DELETE FROM seen WHERE host=? AND time < ?`, host, now.Add(-SeenFor).UnixNano()); err != nil {
		return Result{}, err
	}
	ts := now.UnixNano()
	if _, err := tx.ExecContext(ctx, `UPDATE hosts SET last_seen=?, first_seen=CASE WHEN first_seen=0 THEN ? ELSE first_seen END WHERE name=?`, ts, ts, host); err != nil {
		return Result{}, err
	}
	return res, tx.Commit()
}

// Incident is one host's incident, as the fleet API shows it.
type Incident struct {
	Host       string          `json:"host"`
	ID         string          `json:"id"`
	Time       time.Time       `json:"time"`
	SeverityID int             `json:"severity_id"`
	Status     string          `json:"status"`
	Key        string          `json:"key"`
	Title      string          `json:"title"`
	OCSF       json.RawMessage `json:"ocsf"`
}

// Incident list sizes for the fleet API.
const (
	DefaultIncidents = 100
	MaxIncidents     = 1000
)

// Incidents lists incidents, newest first, for one host or all.
func (s *Store) Incidents(ctx context.Context, host string, limit int) ([]Incident, error) {
	if limit <= 0 || limit > MaxIncidents+1 {
		limit = DefaultIncidents
	}
	rows, err := s.db.QueryContext(ctx, `SELECT host,incident_id,time,severity_id,status,key,title,data FROM incidents
		WHERE (?='' OR host=?) ORDER BY time DESC LIMIT ?`, host, host, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Incident{}
	for rows.Next() {
		var i Incident
		var ms int64
		var data string
		if err := rows.Scan(&i.Host, &i.ID, &ms, &i.SeverityID, &i.Status, &i.Key, &i.Title, &data); err != nil {
			return nil, err
		}
		i.Time, i.OCSF = time.UnixMilli(ms).UTC(), json.RawMessage(data)
		out = append(out, i)
	}
	return out, rows.Err()
}

// Ban is an applied block_ip on one host that has not run out yet.
type Ban struct {
	Host       string    `json:"host"`
	ActionID   string    `json:"action_id"`
	Target     string    `json:"target"`
	Since      time.Time `json:"since"`
	Expires    time.Time `json:"expires"`
	ApprovedBy string    `json:"approved_by,omitempty"`
	IncidentID string    `json:"incident_id,omitempty"`
}

// Bans are the applied block_ip actions still in force at now: the bans
// view, derived from the actions the hosts sent.
func (s *Store) Bans(ctx context.Context, now time.Time) ([]Ban, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host,action_id,target,time,ttl_seconds,approved_by,incident_id FROM actions
		WHERE kind='block_ip' AND status='applied' AND time + ttl_seconds*1000 > ? ORDER BY time DESC`, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ban{}
	for rows.Next() {
		var b Ban
		var ms, ttl int64
		if err := rows.Scan(&b.Host, &b.ActionID, &b.Target, &ms, &ttl, &b.ApprovedBy, &b.IncidentID); err != nil {
			return nil, err
		}
		b.Since = time.UnixMilli(ms).UTC()
		b.Expires = b.Since.Add(time.Duration(ttl) * time.Second)
		out = append(out, b)
	}
	return out, rows.Err()
}
