package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestRuntimes(t *testing.T) {
	ctx := context.Background()
	s, err := Open(filepath.Join(t.TempDir(), "w.db"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if at, rs, err := s.LatestRuntimes(ctx); err != nil || !at.IsZero() || rs == nil || len(rs) != 0 {
		t.Fatalf("empty: %v %v %v", at, rs, err)
	}
	t0 := time.Date(2026, 11, 19, 3, 0, 0, 0, time.UTC)
	first := []model.Runtime{{Kind: "nginx", PID: 10, Unit: "nginx.service", Package: "nginx", Version: "1.22.1-9", Started: t0},
		{Kind: "jvm", PID: 20, Exe: "/opt/app/jre/bin/java", Bundled: true, Version: "17.0.9"}}
	if err := s.SaveRuntimes(ctx, t0, first); err != nil {
		t.Fatal(err)
	}
	second := []model.Runtime{{Kind: "nginx", PID: 10, Package: "nginx", Stale: true}, {Kind: "php-fpm", PID: 30}}
	if err := s.SaveRuntimes(ctx, t0.Add(time.Hour), second); err != nil {
		t.Fatal(err)
	}
	at, rs, err := s.LatestRuntimes(ctx)
	if err != nil || !at.Equal(t0.Add(time.Hour)) || len(rs) != 2 || !rs[0].Stale || rs[1].Kind != "php-fpm" {
		t.Fatalf("replaced: %v %+v %v", at, rs, err)
	}
}
