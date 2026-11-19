package store

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// TestSeededTimings times the hot read paths on a store seeded with 1M
// events, 200k incidents and 100k chat messages. It is the T1 proof and runs
// only with WARDEN_SEEDED=1 (seeding takes a minute or two); set
// WARDEN_SEEDED_DB to reuse a seeded file between runs.
func TestSeededTimings(t *testing.T) {
	if os.Getenv("WARDEN_SEEDED") == "" {
		t.Skip("set WARDEN_SEEDED=1 to run")
	}
	ctx := context.Background()
	path := os.Getenv("WARDEN_SEEDED_DB")
	if path == "" {
		path = filepath.Join(t.TempDir(), "seeded.db")
	}
	_, statErr := os.Stat(path)
	s, err := Open(path, Options{Lossless: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	t0 := time.Unix(1_700_000_000, 0)
	if statErr != nil {
		kinds := []string{model.KindAuthFail, "http.request", "auth.success", "http.probe"}
		for i := range 1_000_000 {
			ip := netip.AddrFrom4([4]byte{198, 51, byte(i % 200), byte(i % 251)})
			s.AppendEvent(model.Event{ID: fmt.Sprintf("e%07d", i), Time: t0.Add(time.Duration(i) * 2 * time.Second), Source: "s",
				Kind: kinds[i%len(kinds)], SrcIP: ip, Raw: "Nov 19 00:00:00 host sshd[1]: Failed password for root from x port 22 ssh2"})
		}
		s.Flush()
		for i := range 200_000 {
			st := model.IncidentClosed
			if i%1000 == 0 {
				st = model.IncidentOpen
			}
			at := t0.Add(time.Duration(i) * 10 * time.Second)
			if err := s.SaveIncident(ctx, &model.Incident{ID: fmt.Sprintf("i%07d", i), Key: fmt.Sprintf("src_ip:198.51.%d.%d", i%200, i%251), Opened: at, Updated: at, State: st}); err != nil {
				t.Fatal(err)
			}
		}
		for c := range 1000 {
			id := fmt.Sprintf("c%04d", c)
			if err := s.CreateConversation(ctx, Conversation{ID: id, Created: t0, Updated: t0}); err != nil {
				t.Fatal(err)
			}
			for m := range 100 {
				if _, err := s.AppendChat(ctx, id, ChatRow{Role: "user", View: []byte(`{}`), Created: t0.Add(time.Duration(c*100+m) * time.Minute), TokensIn: 10}, ""); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	end := t0.Add(2_000_000 * time.Second)
	timeIt := func(name string, n int, fn func() error) {
		start := time.Now()
		for range n {
			if err := fn(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		t.Logf("%-34s %8.2f ms/op", name, float64(time.Since(start).Microseconds())/1000/float64(n))
	}
	timeIt("/v1/ips/{addr} events (limit 100)", 20, func() error {
		_, err := s.QueryEvents(ctx, module.EventQuery{SrcIP: "198.51.7.7", Limit: 100})
		return err
	})
	timeIt("watch count (src_ip, 1h)", 20, func() error {
		_, err := s.CountEvents(ctx, module.EventQuery{SrcIP: "198.51.7.7", Since: end.Add(-time.Hour)})
		return err
	})
	timeIt("watch count (kind, 1h)", 20, func() error {
		_, err := s.CountEvents(ctx, module.EventQuery{Kind: model.KindAuthFail, Since: end.Add(-time.Hour)})
		return err
	})
	timeIt("/v1/status open incidents", 20, func() error {
		var n int
		return s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM incidents WHERE state='open'`).Scan(&n)
	})
	timeIt("/v1/status Counts (cached totals)", 20, func() error {
		_, err := s.Counts(ctx, end)
		return err
	})
	timeIt("chat tokens since 1 day", 20, func() error {
		_, err := s.ChatTokensSince(ctx, t0.Add(100_000*time.Minute-24*time.Hour))
		return err
	})
	timeIt("evidence past incidents (decode)", 20, func() error {
		_, err := s.PastIncidents(ctx, "src_ip:198.51.7.7", 1000)
		return err
	})
	timeIt("evidence past incidents (SQL count)", 20, func() error {
		_, err := s.CountPastIncidents(ctx, "src_ip:198.51.7.7", "", 1000)
		return err
	})
	timeIt("feed monitor SourceCounts (24h)", 5, func() error {
		_, err := s.SourceCounts(ctx, end.Add(-24*time.Hour))
		return err
	})
}
