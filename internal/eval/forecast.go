package eval

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/replay"
)

// Forecast is how the Go forecaster (detector.baseline, P1) did on two
// replayed host-wide series: a distributed SSH spray (60 addresses, 2 tries
// each in 10 minutes, below every per-address rule) and a busy benign hour
// (five times the usual requests, the same 404 share), after three hours of
// warm-up.
type Forecast struct {
	SprayCaught  bool     `json:"spray_caught"`
	BusyAlarm    bool     `json:"busy_hour_false_alarm"`
	WarmupAlarm  bool     `json:"warmup_false_alarm"`
	SpraySignals []string `json:"spray_signals"`
}

// RunForecast replays the series with detector.baseline added to cfg.
func RunForecast(ctx context.Context, base *config.Config) (*Forecast, error) {
	cfg := *base
	cfg.Scorer.Enabled, cfg.Analyst.Enabled = false, false
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("{warmup: 2h, history: 6h}"), &n); err != nil {
		return nil, err
	}
	cfg.Detectors = append(append([]config.ModuleSpec(nil), base.Detectors...), config.ModuleSpec{Module: "detector.baseline", Config: *n.Content[0]})
	dir, err := os.MkdirTemp("", "warden-eval-forecast-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	db := filepath.Join(dir, "w.db")
	earlier := map[string]bool{} // incidents of the previous runs on the store
	run := func(name, auth, web string, now time.Time) ([]string, error) {
		var in []replay.Input
		// A fixed order: auth first (see #217).
		for _, f := range []struct{ tag, body string }{{"sshd", auth}, {"nginx", web}} {
			if f.body == "" {
				continue
			}
			p := filepath.Join(dir, name+"-"+f.tag+".log")
			if err := os.WriteFile(p, []byte(f.body), 0o600); err != nil {
				return nil, err
			}
			in = append(in, replay.Input{Path: p, Tag: f.tag})
		}
		res, err := replay.Run(ctx, &cfg, in, replay.Options{Now: now, DB: db})
		if err != nil {
			return nil, err
		}
		var sigs []string
		for _, inc := range res.Incidents {
			if earlier[inc.ID] {
				continue
			}
			earlier[inc.ID] = true
			for _, s := range inc.Signals {
				if strings.HasPrefix(s.RuleID, "baseline-") {
					sigs = append(sigs, s.RuleID)
				}
			}
		}
		return sigs, nil
	}
	start := time.Date(2026, 11, 18, 6, 0, 0, 0, time.UTC)
	f := &Forecast{}
	a, w := normal(start, 180, 20)
	sigs, err := run("warm", a, w, start.Add(3*time.Hour))
	if err != nil {
		return nil, err
	}
	f.WarmupAlarm = len(sigs) > 0
	busy := start.Add(3 * time.Hour)
	a, w = normal(busy, 60, 100)
	if sigs, err = run("busy", a, w, busy.Add(time.Hour)); err != nil {
		return nil, err
	}
	f.BusyAlarm = len(sigs) > 0
	spray := busy.Add(time.Hour)
	var sb strings.Builder
	for i := range 120 {
		sb.WriteString(sshd(spray.Add(time.Duration(i*5)*time.Second), fmt.Sprintf("192.0.2.%d", i%60+1), fmt.Sprintf("user%d", i%40), 5000+i))
	}
	tail, w := normal(spray.Add(10*time.Minute), 3, 20)
	if f.SpraySignals, err = run("spray", sb.String()+tail, w, spray.Add(15*time.Minute)); err != nil {
		return nil, err
	}
	for _, s := range f.SpraySignals {
		if s == "baseline-host-auth-fail" {
			f.SprayCaught = true
		}
	}
	return f, nil
}

func sshd(at time.Time, ip, user string, pid int) string {
	return fmt.Sprintf("%s web1 sshd[%d]: Failed password for %s from %s port %d ssh2\n", at.Format(time.Stamp), pid, user, ip, 40000+pid%20000)
}

func nginx(at time.Time, ip string, status int) string {
	return fmt.Sprintf("%s - - [%s] \"GET /p HTTP/1.1\" %d 512 \"-\" \"Mozilla/5.0\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), status)
}

// normal is `minutes` of usual traffic: a few failed logins from the same
// handful of addresses, and `rate` requests a minute, 1 in 20 a 404.
func normal(from time.Time, minutes, rate int) (auth, web string) {
	var a, w strings.Builder
	for m := range minutes {
		at := from.Add(time.Duration(m) * time.Minute)
		for i := range 1 + m%3 {
			a.WriteString(sshd(at.Add(time.Duration(i)*7*time.Second), fmt.Sprintf("203.0.113.%d", 1+(m+i)%5), "root", 1000+m*3+i))
		}
		for i := range rate {
			status := 200
			if i%20 == 0 {
				status = 404
			}
			w.WriteString(nginx(at.Add(time.Duration(i)*time.Second*50/time.Duration(rate)), fmt.Sprintf("198.51.100.%d", i%50+1), status))
		}
	}
	return a.String(), w.String()
}
