package correlate

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

func TestCorrelate(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(time.Hour)
	sig := func(rule string, sev model.Severity, at time.Duration) model.Signal {
		return model.Signal{RuleID: rule, Severity: sev, Key: "ip:1.2.3.4", Time: t0.Add(at)}
	}

	r1 := c.Add(sig("ssh", model.SevMedium, 0))
	if !r1.New {
		t.Fatal("first signal should open an incident")
	}
	r2 := c.Add(sig("ssh", model.SevMedium, 10*time.Minute))
	if r2.New || r2.Incident.ID != r1.Incident.ID || r2.Escalated {
		t.Fatal("same rule within window should join without escalation")
	}
	r3 := c.Add(sig("probe", model.SevMedium, 20*time.Minute))
	if !r3.Escalated || r3.Incident.Severity != model.SevHigh {
		t.Fatalf("two distinct rules should escalate to high, got %s", r3.Incident.Severity)
	}
	r4 := c.Add(sig("ssh", model.SevLow, 2*time.Hour))
	if !r4.New || r4.Incident.ID == r1.Incident.ID {
		t.Fatal("signal after window should open a new incident")
	}
	if n := len(c.Expire(t0.Add(5 * time.Hour))); n != 1 || c.Open() != 0 {
		t.Fatalf("expected 1 expired incident, got %d (open %d)", n, c.Open())
	}
}

func TestRestore(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	stored := func(id string, updated time.Duration, nsig int) *model.Incident {
		inc := &model.Incident{ID: id, Key: "ip:1.2.3.4", Opened: t0, Updated: t0.Add(updated), Severity: model.SevHigh, State: model.IncidentOpen}
		for range nsig {
			inc.Signals = append(inc.Signals, model.Signal{RuleID: "ssh", Severity: model.SevHigh, Key: inc.Key, Time: t0})
		}
		return inc
	}
	tests := []struct {
		name    string
		restore []*model.Incident
		at      time.Duration // the next signal
		wantID  string        // "" = a new incident
		wantSig int
	}{
		{"joins within the window", []*model.Incident{stored("a", 0, 3)}, 30 * time.Minute, "a", 4},
		{"window counts from the stored update", []*model.Incident{stored("a", 50*time.Minute, 1)}, 100 * time.Minute, "a", 2},
		{"too old: new incident", []*model.Incident{stored("a", 0, 1)}, 2 * time.Hour, "", 1},
		{"newer of two wins", []*model.Incident{stored("a", 0, 1), stored("b", time.Minute, 1), stored("c", 0, 1)}, 10 * time.Minute, "b", 2},
		{"signals stay capped", []*model.Incident{stored("a", 0, MaxSignalsPerIncident+5)}, time.Minute, "a", MaxSignalsPerIncident},
		{"nil and keyless ignored", []*model.Incident{nil, {ID: "x"}}, 0, "", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(time.Hour)
			for _, inc := range tt.restore {
				c.Restore(inc)
			}
			r := c.Add(model.Signal{RuleID: "ssh", Severity: model.SevLow, Key: "ip:1.2.3.4", Time: t0.Add(tt.at)})
			if tt.wantID == "" {
				if !r.New {
					t.Fatalf("joined %s, want a new incident", r.Incident.ID)
				}
			} else if r.New || r.Incident.ID != tt.wantID {
				t.Fatalf("incident %s (new=%v), want %s", r.Incident.ID, r.New, tt.wantID)
			}
			if len(r.Incident.Signals) != tt.wantSig {
				t.Fatalf("signals = %d, want %d", len(r.Incident.Signals), tt.wantSig)
			}
			if tt.wantID != "" && r.Incident.Severity != model.SevHigh {
				t.Fatalf("severity = %s, want the stored high", r.Incident.Severity)
			}
		})
	}
}

func TestLinks(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ent := func(kv ...string) []model.Entity {
		var out []model.Entity
		for i := 0; i+1 < len(kv); i += 2 {
			out = append(out, model.Entity{Kind: kv[i], Value: kv[i+1]})
		}
		return out
	}
	sig := func(id, rule, key string, at time.Duration, e []model.Entity) model.Signal {
		return model.Signal{ID: id, RuleID: rule, Severity: model.SevHigh, Key: key, Time: t0.Add(at), Entities: e}
	}
	const shellFile = "/var/www/html/uploads/x.php"
	upload := sig("up", "upload-then-flagged", "src_ip:203.0.113.7", 0, ent(model.EntityFile, shellFile, model.EntityDir, "/var/www/html/uploads"))
	shell := func(at time.Duration, cwd string) model.Signal {
		return sig("sh", "exec-service-shell", "user:www-data|exe:/usr/bin/dash", at,
			ent(model.EntityPID, "1172", model.EntityPPID, "1171", model.EntityCwd, cwd, model.EntityExe, "/usr/bin/dash"))
	}
	// Workers 1100 and 1171 started ten minutes before the upload and
	// crashed at 3m: 1171 was alive when the shell ran under it at 1m.
	crashed := func(pid string, from, to time.Duration) model.Entity {
		return model.Entity{Kind: model.EntityCrashed, Value: pid, At: t0.Add(from), Until: t0.Add(to)}
	}
	crash := sig("cr", "service-crash-loop", "comm:php-fpm", 3*time.Minute, []model.Entity{crashed("1100", -10*time.Minute, 3*time.Minute), crashed("1171", -10*time.Minute, 3*time.Minute)})

	tests := []struct {
		name    string
		before  []model.Signal
		restore bool // reload the incidents before the last signal, as at a restart
		add     model.Signal
		wantKey string // the key of the incident the last signal ends in
		wantVia string // "" = not linked
	}{
		{"shell in the flagged file's folder joins the requester", []model.Signal{upload}, false, shell(time.Minute, "/var/www/html/uploads"), "src_ip:203.0.113.7", "dir"},
		{"an unflagged program from /tmp stays apart", []model.Signal{upload}, false,
			sig("tmp", "exec-service-tmp", "user:www-data|exe:/tmp/x", time.Minute, ent(model.EntityExe, "/tmp/x", model.EntityCwd, "/")),
			"user:www-data|exe:/tmp/x", ""},
		{"a held file path found by exe", []model.Signal{sig("up", "upload-then-flagged", "src_ip:203.0.113.7", 0, ent(model.EntityFile, "/tmp/x"))}, false,
			sig("tmp", "exec-service-tmp", "user:www-data|exe:/tmp/x", time.Minute, ent(model.EntityExe, "/tmp/x")),
			"src_ip:203.0.113.7", "file"},
		{"the crash of the shell's parent joins through the shell", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, false, crash, "src_ip:203.0.113.7", "pid"},
		{"a crash of other processes stays apart", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, false,
			sig("cr", "service-crash-loop", "comm:php-fpm", 3*time.Minute, []model.Entity{crashed("999", -10*time.Minute, 3*time.Minute)}), "comm:php-fpm", ""},
		{"a reused pid that started after the exec: no link", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, false,
			sig("cr", "service-crash-loop", "comm:php-fpm", 20*time.Minute, []model.Entity{crashed("1171", 10*time.Minute, 20*time.Minute)}), "comm:php-fpm", ""},
		{"a pid that crashed before the exec: no link", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, false,
			sig("cr", "service-crash-loop", "comm:php-fpm", 3*time.Minute, []model.Entity{crashed("1171", -10*time.Minute, -time.Minute)}), "comm:php-fpm", ""},
		{"a crash with no start time: no link", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, false,
			sig("cr", "service-crash-loop", "comm:php-fpm", 3*time.Minute, ent(model.EntityCrashed, "1171")), "comm:php-fpm", ""},
		{"a shell elsewhere stays apart", []model.Signal{upload}, false, shell(time.Minute, "/srv/app"), "user:www-data|exe:/usr/bin/dash", ""},
		{"cwd / links nothing", []model.Signal{sig("up", "upload-then-flagged", "src_ip:203.0.113.7", 0, ent(model.EntityFile, "/x.php", model.EntityDir, "/"))}, false,
			shell(time.Minute, "/"), "user:www-data|exe:/usr/bin/dash", ""},
		{"pid 1 links nothing", []model.Signal{sig("a", "exec-service-shell", "user:a", 0, ent(model.EntityPPID, "1"))}, false,
			sig("cr", "service-crash-loop", "comm:x", time.Minute, []model.Entity{crashed("1", -time.Hour, time.Minute)}), "comm:x", ""},
		{"too late: own incident", []model.Signal{upload}, false, shell(2*time.Hour, "/var/www/html/uploads"), "user:www-data|exe:/usr/bin/dash", ""},
		{"own open key wins over a link", []model.Signal{upload, sig("old", "exec-service-shell", "user:www-data|exe:/usr/bin/dash", 0, nil)}, false,
			shell(time.Minute, "/var/www/html/uploads"), "user:www-data|exe:/usr/bin/dash", ""},
		{"the folder stays with the first requester", []model.Signal{upload, sig("req", "file-request-flagged", "src_ip:198.51.100.9", 0, ent(model.EntityFile, shellFile, model.EntityDir, "/var/www/html/uploads"))}, false,
			shell(time.Minute, "/var/www/html/uploads"), "src_ip:203.0.113.7", "dir"},
		{"a file alone holds no folder", []model.Signal{sig("up", "upload-then-flagged", "src_ip:203.0.113.7", 0, ent(model.EntityFile, "/var/www/html/x.php"))}, false,
			shell(time.Minute, "/var/www/html"), "user:www-data|exe:/usr/bin/dash", ""},
		{"two incidents hold a pid: no link", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads"), sig("o", "exec-service-shell", "user:other", 0, ent(model.EntityPPID, "1171"))}, false,
			crash, "comm:php-fpm", ""},
		{"a second requester of the flagged file keeps its own incident", []model.Signal{upload}, false,
			sig("req", "file-request-flagged", "src_ip:198.51.100.9", time.Minute, ent(model.EntityFile, shellFile)), "src_ip:198.51.100.9", ""},
		{"an address inside a key links nothing", []model.Signal{upload}, false,
			sig("k", "exec-service-shell", "user:www-data|src_ip:203.0.113.7", time.Minute, nil), "user:www-data|src_ip:203.0.113.7", ""},
		{"execs from one worker keep their own incidents", []model.Signal{shell(0, "/srv/app")}, false,
			sig("curl", "exec-service-downloader", "user:www-data|exe:/usr/bin/curl", time.Minute, ent(model.EntityPPID, "1171", model.EntityCwd, "/srv/app")),
			"user:www-data|exe:/usr/bin/curl", ""},
		{"links survive a restart", []model.Signal{upload, shell(time.Minute, "/var/www/html/uploads")}, true, crash, "src_ip:203.0.113.7", "pid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(time.Hour)
			for _, s := range tt.before {
				c.Add(s)
			}
			if tt.restore {
				old := c
				c = New(time.Hour)
				for _, inc := range old.open {
					c.Restore(inc)
				}
			}
			r := c.Add(tt.add)
			if r.Incident.Key != tt.wantKey {
				t.Fatalf("joined %q, want %q", r.Incident.Key, tt.wantKey)
			}
			if tt.wantVia == "" {
				if r.Link != nil {
					t.Fatalf("linked via %s, want no link", r.Link.Via)
				}
				return
			}
			if r.Link == nil || r.Link.Via != tt.wantVia || r.Link.Key != tt.add.Key || r.Link.Rule != tt.add.RuleID {
				t.Fatalf("link = %+v, want via %s", r.Link, tt.wantVia)
			}
			if n := len(r.Incident.Links); n == 0 || r.Incident.Links[n-1] != *r.Link {
				t.Fatalf("incident links = %+v, want the link recorded", r.Incident.Links)
			}
			if r.Link.Reason == "" {
				t.Fatalf("link %+v has no reason", r.Link)
			}
			if r.Incident.Signals[len(r.Incident.Signals)-1].ID != tt.add.ID {
				t.Fatal("the linked signal is not on the incident")
			}
		})
	}
}

func TestLinkOnce(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(time.Hour)
	c.Add(model.Signal{ID: "up", RuleID: "upload-then-flagged", Key: "src_ip:203.0.113.7", Time: t0,
		Entities: []model.Entity{{Kind: model.EntityDir, Value: "/var/www/html/uploads"}}})
	for i, want := range []bool{true, false, false} {
		r := c.Add(model.Signal{ID: model.NewID(t0), RuleID: "exec-service-shell", Key: "user:www-data|exe:/usr/bin/dash", Time: t0.Add(time.Duration(i+1) * time.Minute),
			Entities: []model.Entity{{Kind: model.EntityCwd, Value: "/var/www/html/uploads"}}})
		if r.Incident.Key != "src_ip:203.0.113.7" || (r.Link != nil) != want {
			t.Fatalf("shell %d: incident %s, link %v, want link %v", i, r.Incident.Key, r.Link, want)
		}
	}
	if inc := c.Get("src_ip:203.0.113.7"); len(inc.Links) != 1 || len(inc.Signals) != 4 {
		t.Fatalf("links %d, signals %d; want 1 and 4", len(inc.Links), len(inc.Signals))
	}

	// A full incident takes no more signals, so it records no link either.
	full := New(time.Hour)
	full.Add(model.Signal{ID: "up", RuleID: "upload-then-flagged", Key: "src_ip:203.0.113.7", Time: t0,
		Entities: []model.Entity{{Kind: model.EntityDir, Value: "/var/www/html/uploads"}}})
	for i := 1; i < MaxSignalsPerIncident; i++ {
		full.Add(model.Signal{ID: "p", RuleID: "probe", Key: "src_ip:203.0.113.7", Time: t0})
	}
	r := full.Add(model.Signal{ID: "sh", RuleID: "exec-service-shell", Key: "user:www-data", Time: t0.Add(time.Minute),
		Entities: []model.Entity{{Kind: model.EntityCwd, Value: "/var/www/html/uploads"}}})
	if r.Link != nil || len(r.Incident.Links) != 0 {
		t.Fatalf("link %+v on a full incident", r.Link)
	}
}

func TestLinksExpire(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c := New(time.Hour)
	c.Add(model.Signal{ID: "a", RuleID: "upload-then-flagged", Key: "src_ip:203.0.113.7", Time: t0,
		Entities: []model.Entity{{Kind: model.EntityFile, Value: "/var/www/html/uploads/x.php"}, {Kind: model.EntityDir, Value: "/var/www/html/uploads"}}})
	if len(c.held) != 2 {
		t.Fatalf("held = %d, want the file and its folder", len(c.held))
	}
	c.Expire(t0.Add(2 * time.Hour))
	if len(c.held) != 0 || c.Open() != 0 {
		t.Fatalf("held = %d, open = %d after expiry, want 0", len(c.held), c.Open())
	}
}

// Two attackers upload a webshell to the same path an hour apart. Each
// attacker's shell and crashes end in that attacker's incident: the folder
// follows the newest upload tie, and a crashed worker only finds the exec
// that ran while it was alive.
func TestLinksNewestRequester(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	const (
		file = "/var/www/html/uploads/x.php"
		dir  = "/var/www/html/uploads"
		a    = "src_ip:203.0.113.7"
		b    = "src_ip:198.51.100.40"
		hA   = "aaaa"
		hB   = "bbbb"
	)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	sig := func(rule, key string, d time.Duration, e ...model.Entity) model.Signal {
		return model.Signal{ID: model.NewID(at(d)), RuleID: rule, Severity: model.SevHigh, Key: key, Time: at(d), Entities: e}
	}
	uploadOf := func(key, file string, d time.Duration, hash string) model.Signal {
		return sig("upload-then-flagged", key, d+2*time.Minute,
			model.Entity{Kind: model.EntityFile, Value: file, At: at(d), Hash: hash}, model.Entity{Kind: model.EntityDir, Value: dir, At: at(d), Hash: hash})
	}
	upload := func(key string, d time.Duration, hash string) model.Signal { return uploadOf(key, file, d, hash) }
	request := func(key string, d time.Duration, hash string) model.Signal {
		return sig("file-request-flagged", key, d,
			model.Entity{Kind: model.EntityFile, Value: file, Hash: hash}, model.Entity{Kind: model.EntityDir, Value: dir, Hash: hash})
	}
	shell := func(d time.Duration, ppid string) model.Signal {
		return sig("exec-service-shell", "user:www-data|exe:/usr/bin/dash", d,
			model.Entity{Kind: model.EntityPPID, Value: ppid}, model.Entity{Kind: model.EntityCwd, Value: dir})
	}
	crash := func(d time.Duration, pid string, started time.Duration) model.Signal {
		return sig("service-crash-loop", "comm:php-fpm", d, model.Entity{Kind: model.EntityCrashed, Value: pid, At: at(started), Until: at(d)})
	}
	busyB := []model.Signal{upload(b, time.Hour, hB)}
	for i := range 20 {
		busyB = append(busyB, shell(time.Hour+time.Duration(5+i)*time.Minute, "1171"))
	}
	// Attacker A: upload at 0, shell under worker 1171 at 5m, which crashes
	// at 7m; the master respawns 1171's pid later. A keeps probing.
	runA := []model.Signal{upload(a, 0, hA), shell(5*time.Minute, "1171"), crash(7*time.Minute, "1171", -time.Hour), sig("path-probe", a, 55*time.Minute)}

	tests := []struct {
		name    string
		before  []model.Signal
		restore bool
		add     model.Signal
		wantKey string
		wantVia string
	}{
		{"A alone: the shell joins A", runA[:1], false, shell(5*time.Minute, "1171"), a, "dir"},
		{"A alone: the crash joins A", runA[:2], false, crash(7*time.Minute, "1171", -time.Hour), a, "pid"},
		{"B's shell an hour later joins B", append(slices.Clone(runA), upload(b, time.Hour, hB)), false, shell(time.Hour+5*time.Minute, "2171"), b, "dir"},
		{"B's crash joins B", append(slices.Clone(runA), upload(b, time.Hour, hB), shell(time.Hour+5*time.Minute, "2171")), false,
			crash(time.Hour+7*time.Minute, "2171", 50*time.Minute), b, "pid"},
		{"B's worker reuses A's pid: B, not A", append(slices.Clone(runA), upload(b, time.Hour, hB), shell(time.Hour+5*time.Minute, "1171")), false,
			crash(time.Hour+7*time.Minute, "1171", 30*time.Minute), b, "pid"},
		{"a reused pid outside A's exec: no link", append(slices.Clone(runA), sig("path-probe", a, time.Hour)), false,
			crash(time.Hour+7*time.Minute, "1171", 30*time.Minute), "comm:php-fpm", ""},
		{"A requesting the file again does not take it back", append(slices.Clone(runA), upload(b, time.Hour, hB), request(a, time.Hour+3*time.Minute, hB)), false,
			shell(time.Hour+5*time.Minute, "2171"), b, "dir"},
		{"A's older upload signal arriving late does not take it back", append(slices.Clone(runA), upload(b, time.Hour, hB), upload(a, 0, hA)), false,
			shell(time.Hour+5*time.Minute, "2171"), b, "dir"},
		{"B uploads another file to the folder: the folder links neither", append(slices.Clone(runA), uploadOf(b, dir+"/y.php", time.Hour, hB)), false,
			shell(time.Hour+5*time.Minute, "2171"), "user:www-data|exe:/usr/bin/dash", ""},
		{"a busy incident does not push out another's pid hold", append(slices.Clone(runA), busyB...), false,
			crash(time.Hour+30*time.Minute, "1171", -2*time.Hour), "comm:php-fpm", ""},
		{"a restart keeps the newest tie", append(slices.Clone(runA), upload(b, time.Hour, hB)), true, shell(time.Hour+5*time.Minute, "2171"), b, "dir"},
		{"B's tie, B's incident closed: own incident, never A's", append(slices.Clone(runA), upload(b, time.Hour, hB), sig("path-probe", a, 2*time.Hour), sig("path-probe", a, 3*time.Hour+30*time.Minute)), false,
			shell(3*time.Hour+31*time.Minute, "2171"), "user:www-data|exe:/usr/bin/dash", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New(2 * time.Hour)
			for _, s := range tt.before {
				c.Add(s)
			}
			if tt.restore {
				old := c
				c = New(2 * time.Hour)
				for _, inc := range old.open {
					c.Restore(inc)
				}
			}
			r := c.Add(tt.add)
			if r.Incident.Key != tt.wantKey {
				t.Fatalf("joined %q, want %q (link %+v)", r.Incident.Key, tt.wantKey, r.Link)
			}
			if tt.wantVia == "" {
				if r.Link != nil {
					t.Fatalf("linked %+v, want no link", r.Link)
				}
				return
			}
			if r.Link == nil || r.Link.Via != tt.wantVia || r.Link.Reason == "" {
				t.Fatalf("link %+v, want via %s with a reason", r.Link, tt.wantVia)
			}
			if tt.wantVia == "dir" && tt.wantKey == b && !strings.Contains(r.Link.Reason, hB) {
				t.Fatalf("reason %q does not name B's upload", r.Link.Reason)
			}
		})
	}
}
