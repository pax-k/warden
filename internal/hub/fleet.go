package hub

import (
	"context"
	"strings"
	"time"
)

// The fleet view (W3): one read-only summary of every host, for the hub's
// dashboard and GET /hub/v1/fleet. Nothing here acts; approvals stay on
// each host's own dashboard.

// FleetPerHost bounds each host's lists in the fleet view.
const FleetPerHost = 5

// Fleet is the fleet view.
type Fleet struct {
	Customer string      `json:"customer"`
	Time     time.Time   `json:"time"`
	Hosts    []FleetHost `json:"hosts"`
}

// FleetHost is one host's row.
type FleetHost struct {
	Name      string    `json:"name"`
	Revoked   bool      `json:"revoked"`
	FirstSeen time.Time `json:"first_seen,omitzero"`
	LastSeen  time.Time `json:"last_seen,omitzero"`
	// Dashboard is the host's own dashboard URL, from hub.yaml dashboards.
	Dashboard string `json:"dashboard,omitempty"`
	// OpenIncidents counts them all; Incidents are the latest few.
	OpenIncidents int             `json:"open_incidents"`
	Incidents     []FleetIncident `json:"incidents"`
	// Bans are the applied bans in force; Pending are bans another host's
	// operator approved, waiting for this host's operator (W2).
	Bans    []FleetBan `json:"bans"`
	Pending []FleetBan `json:"pending"`
}

// FleetIncident is an open incident in the fleet view.
type FleetIncident struct {
	ID         string    `json:"id"`
	Time       time.Time `json:"time"`
	SeverityID int       `json:"severity_id"` // OCSF: 1 informational … 5 critical
	Status     string    `json:"status"`
	Key        string    `json:"key"`
	Title      string    `json:"title"`
}

// FleetBan is a ban in force, or a shared one pending.
type FleetBan struct {
	ActionID string    `json:"action_id"`
	Target   string    `json:"target"`
	Since    time.Time `json:"since"`
	Expires  time.Time `json:"expires"`
	// Origin is the host whose operator approved a pending shared ban.
	Origin     string `json:"origin,omitempty"`
	ApprovedBy string `json:"approved_by,omitempty"`
}

// Fleet builds the fleet view at now.
func (s *Store) Fleet(ctx context.Context, now time.Time, dashboards map[string]string) (*Fleet, error) {
	hs, err := s.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	f := &Fleet{Time: now, Hosts: make([]FleetHost, 0, len(hs))}
	idx := map[string]int{}
	for _, h := range hs {
		idx[h.Name] = len(f.Hosts)
		f.Hosts = append(f.Hosts, FleetHost{Name: h.Name, Revoked: h.Revoked, FirstSeen: h.FirstSeen, LastSeen: h.LastSeen,
			Dashboard: dashboards[h.Name], OpenIncidents: h.Incidents, Incidents: []FleetIncident{}, Bans: []FleetBan{}, Pending: []FleetBan{}})
	}
	for i := range f.Hosts {
		h := &f.Hosts[i]
		rows, err := s.db.QueryContext(ctx, `SELECT incident_id,time,severity_id,status,key,title FROM incidents
			WHERE host=? AND status!='closed' ORDER BY time DESC LIMIT ?`, h.Name, FleetPerHost)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var x FleetIncident
			var ms int64
			if err := rows.Scan(&x.ID, &ms, &x.SeverityID, &x.Status, &x.Key, &x.Title); err != nil {
				rows.Close()
				return nil, err
			}
			x.Time = time.UnixMilli(ms).UTC()
			h.Incidents = append(h.Incidents, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT host,action_id,target,time,ttl_seconds,status,approved_by,proposed_by FROM actions
		WHERE kind='block_ip' AND status IN ('applied','pending') AND time + ttl_seconds*1000 > ? ORDER BY time DESC`, now.UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var host, status, by string
		var b FleetBan
		var ms, ttl int64
		if err := rows.Scan(&host, &b.ActionID, &b.Target, &ms, &ttl, &status, &b.ApprovedBy, &by); err != nil {
			return nil, err
		}
		i, ok := idx[host]
		if !ok {
			continue
		}
		b.Since = time.UnixMilli(ms).UTC()
		b.Expires = b.Since.Add(time.Duration(ttl) * time.Second)
		h := &f.Hosts[i]
		switch origin, shared := strings.CutPrefix(by, "hub:"); {
		case status == "applied" && len(h.Bans) < FleetPerHost:
			h.Bans = append(h.Bans, b)
		case status == "pending" && shared && len(h.Pending) < FleetPerHost:
			b.Origin = origin
			h.Pending = append(h.Pending, b)
		}
	}
	return f, rows.Err()
}
