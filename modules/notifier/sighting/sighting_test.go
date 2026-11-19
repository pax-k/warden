package sighting

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string) *Notifier {
	t.Helper()
	var n yaml.Node
	yaml.Unmarshal([]byte(cfg), &n)
	s := &Notifier{}
	if err := s.Provision(context.Background(), module.Deps{Host: "web1"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return s
}

var t0 = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)

func incident(sev model.Severity) model.Report {
	inc := &model.Incident{ID: "inc1", Key: "src_ip:198.51.100.7", Severity: sev, Opened: t0, Updated: t0.Add(time.Minute),
		Signals: []model.Signal{{RuleID: "ssh-bruteforce"}, {RuleID: "ssh-bruteforce"}, {RuleID: "ssh-login-after-failures"}}}
	return model.Report{Kind: model.ReportIncident, Time: t0, Incident: inc}
}

func TestMISP(t *testing.T) {
	var bodies []map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		if r.URL.Path == "/sightings/add" {
			bodies = append(bodies, b)
		}
		w.Write([]byte(`{"Sighting":{}}`))
	}))
	defer srv.Close()
	t.Setenv("MISP_KEY", "k1")
	n := provision(t, "target: misp\nurl: "+srv.URL+"\nkey_env: MISP_KEY\n")
	if err := n.Notify(context.Background(), incident(model.SevMedium)); err != nil || len(bodies) != 0 {
		t.Fatalf("below min_severity must not be sent: %v %d", err, len(bodies))
	}
	if err := n.Notify(context.Background(), incident(model.SevCritical)); err != nil {
		t.Fatal(err)
	}
	rej := model.Report{Kind: model.ReportRejected, Time: t0, Actions: []model.Action{{ID: "a1", Kind: model.ActBlockIP, Target: "198.51.100.8", By: "rule:http-path-probe"}}}
	if err := n.Notify(context.Background(), rej); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || auth != "k1" || bodies[0]["type"] != "0" || bodies[1]["type"] != "1" ||
		bodies[0]["values"].([]any)[0] != "198.51.100.7" || bodies[1]["values"].([]any)[0] != "198.51.100.8" || bodies[0]["source"] != "warden web1" {
		t.Fatalf("misp: %v", bodies)
	}
	if !n.Wants(model.ReportUnbanned) || n.Wants(model.ReportDigest) {
		t.Fatal("report filter")
	}
}

func TestSTIXFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sightings.jsonl")
	n := provision(t, "target: stix-file\npath: "+path+"\nmin_severity: high\n")
	n.Notify(context.Background(), incident(model.SevHigh))
	n.Notify(context.Background(), model.Report{Kind: model.ReportUnbanned, Time: t0, Actions: []model.Action{{ID: "a2", Kind: model.ActBlockIP, Target: "2001:db8::9"}}})
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines: %d", len(lines))
	}
	var bundle struct {
		Objects []map[string]any `json:"objects"`
	}
	json.Unmarshal([]byte(lines[0]), &bundle)
	sight, ind := bundle.Objects[2], bundle.Objects[1]
	if sight["type"] != "sighting" || sight["count"].(float64) != 3 || sight["sighting_of_ref"] != ind["id"] ||
		ind["pattern"] != "[ipv4-addr:value = '198.51.100.7']" || !strings.Contains(sight["description"].(string), "ssh-login-after-failures") {
		t.Fatalf("bundle: %s", lines[0])
	}
	if strings.Contains(lines[0], "auth.log") || strings.Contains(lines[0], "root") {
		t.Fatal("log content must not leave the host")
	}
	json.Unmarshal([]byte(lines[1]), &bundle)
	if bundle.Objects[2]["x_opencti_negative"] != true || bundle.Objects[1]["pattern"] != "[ipv6-addr:value = '2001:db8::9']" {
		t.Fatalf("negative: %s", lines[1])
	}
	// Same incident again: same ids (idempotent on import).
	n.Notify(context.Background(), incident(model.SevHigh))
	b, _ = os.ReadFile(path)
	l := strings.Split(strings.TrimSpace(string(b)), "\n")
	var a1, a3 struct {
		ID string `json:"id"`
	}
	json.Unmarshal([]byte(l[0]), &a1)
	json.Unmarshal([]byte(l[2]), &a3)
	if a1.ID != a3.ID {
		t.Fatal("resent sighting must keep its id")
	}
	_ = io.EOF
}

func TestSTIXFileRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "sightings.jsonl")
	// Off by default: the file only grows.
	n := provision(t, "target: stix-file\npath: "+path+"\n")
	for range 5 {
		n.Notify(ctx, incident(model.SevHigh))
	}
	if _, err := os.Stat(path + ".1"); err == nil {
		t.Fatal("rotated without max_bytes")
	}
	one, _ := os.Stat(path)
	line := one.Size() / 5

	os.Remove(path)
	n = provision(t, "target: stix-file\npath: "+path+"\nmax_bytes: "+itoa(2*line)+"\nkeep: 2\n")
	for range 7 {
		n.Notify(ctx, incident(model.SevHigh))
	}
	for _, p := range []string{path, path + ".1", path + ".2"} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if st.Size() > 2*line {
			t.Errorf("%s is %d bytes, over max_bytes %d", p, st.Size(), 2*line)
		}
	}
	if _, err := os.Stat(path + ".3"); err == nil {
		t.Fatal("kept more than keep: 2 rotated files")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
