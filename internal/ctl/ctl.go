// Package ctl is the daemon's local control API (HTTP over a unix socket) and
// its client, used by `warden ctl …`.
package ctl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/evidence"
	"github.com/pax-k/warden/internal/harden"
	"github.com/pax-k/warden/internal/report"
	"github.com/pax-k/warden/internal/scan"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Handler builds the control API.
func Handler(e *core.Engine, extra ...func(*http.ServeMux)) http.Handler {
	mux := http.NewServeMux()
	for _, add := range extra {
		add(mux)
	}
	st := e.Store()
	write := writeJSON
	limit := func(r *http.Request) int {
		n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		return n
	}
	registerExtra(mux, e)
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		s, err := e.Status(r.Context())
		write(w, s, err)
	})
	mux.HandleFunc("GET /v1/incidents", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f := store.IncidentFilter{Key: q.Get("key"), State: model.IncidentState(q.Get("state")), Container: q.Get("container"), Limit: limit(r)}
		if v := q.Get("min_severity"); v != "" {
			sev, ok := model.ParseSeverity(v)
			if !ok {
				badRequest(w, fmt.Errorf("bad min_severity %q", v))
				return
			}
			f.MinSeverity = sev
		}
		var err error
		if f.Since, err = parseTime(q.Get("since"), e.Now(), time.Time{}); err != nil {
			badRequest(w, err)
			return
		}
		v, err := st.FindIncidents(r.Context(), f)
		write(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("GET /v1/incidents/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.GetIncident(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	// The code-computed facts the analyst judges (internal/evidence), so the
	// operator sees the same view. Built on request; never stored.
	mux.HandleFunc("GET /v1/incidents/{id}/evidence", func(w http.ResponseWriter, r *http.Request) {
		inc, err := st.GetIncident(r.Context(), r.PathValue("id"))
		if err != nil {
			write(w, nil, err)
			return
		}
		ev, err := evidence.Build(r.Context(), st, inc, e.Now(), e.Protected, e.CVEFacts)
		if err != nil {
			write(w, nil, err)
			return
		}
		out := EvidenceView{Evidence: ev, Hash: ev.Hash}
		if a := inc.Assessment; a != nil {
			out.AssessedHash = a.EvidenceHash
		}
		write(w, out, nil)
	})
	// The decision log (P0c): each analyst assessment with its model,
	// evidence hash, answers and the labels operators gave it.
	mux.HandleFunc("GET /v1/decision-log", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f := store.DecisionFilter{IncidentID: q.Get("incident"), By: q.Get("by"), Limit: limit(r)}
		var err error
		if f.Since, err = parseTime(q.Get("since"), e.Now(), time.Time{}); err != nil {
			badRequest(w, err)
			return
		}
		v, err := st.FindDecisions(r.Context(), f)
		write(w, emptyIfNil(v), err)
	})
	// Operator labels (P0d): benign|malicious on an incident, confirm|reject
	// on an assessment or an action. The actor is the server's, not the body's.
	mux.HandleFunc("POST /v1/labels", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Note  string `json:"note"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		v, err := e.Label(r.Context(), in.ID, in.Label, in.Note)
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/labels", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		v, err := st.FindLabels(r.Context(), store.LabelFilter{IncidentID: q.Get("incident"), DecisionID: q.Get("decision"),
			ActionID: q.Get("action"), Limit: limit(r)})
		write(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("GET /v1/actions", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		v, err := st.FindActions(r.Context(), store.ActionFilter{Status: model.ActionStatus(q.Get("status")),
			Target: q.Get("target"), IncidentID: q.Get("incident"), Limit: limit(r)})
		write(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("GET /v1/actions/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.GetActionRow(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("POST /v1/actions/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.Approve(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("POST /v1/actions/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.Reject(r.Context(), r.PathValue("id"))
		write(w, v, err)
	})
	mux.HandleFunc("GET /v1/bans", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.ActiveBans(r.Context())
		write(w, emptyIfNil(v), err)
	})
	mux.HandleFunc("DELETE /v1/bans/{target}", func(w http.ResponseWriter, r *http.Request) {
		n, err := e.Unban(r.Context(), r.PathValue("target"))
		write(w, map[string]int{"reverted": n}, err)
	})
	mux.HandleFunc("POST /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		v, err := e.RunAudit(r.Context())
		write(w, v, err)
	})
	// The runtime inventory of the last audit (auditor.runtime, E1a).
	mux.HandleFunc("GET /v1/runtimes", func(w http.ResponseWriter, r *http.Request) {
		at, rs, err := st.LatestRuntimes(r.Context())
		out := map[string]any{"runtimes": rs}
		if !at.IsZero() {
			out["time"] = at
		}
		write(w, out, err)
	})
	// warden-runtime.service submits its inventory and findings here.
	mux.HandleFunc("POST /v1/runtimes", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Findings []model.Finding `json:"findings"`
			Runtimes []model.Runtime `json:"runtimes"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		err := e.SubmitRuntime(r.Context(), in.Findings, in.Runtimes)
		write(w, map[string]int{"runtimes": len(in.Runtimes), "findings": len(in.Findings)}, err)
	})
	// warden-scan.service sends its YARA hits here (I7a). Its user may call
	// nothing else on the ctl socket (Restrict).
	mux.HandleFunc("POST /v1/scan", func(w http.ResponseWriter, r *http.Request) {
		var in scan.Report
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		res, err := e.SubmitScan(r.Context(), in)
		write(w, res, err)
	})
	// warden harden apply/rollback (run by root) report what they did. The
	// daemon records an event and a counter; it acts on nothing. Only root
	// may send one ("ctl" alone is a peer the kernel can't name, off Linux).
	mux.HandleFunc("POST /v1/harden", func(w http.ResponseWriter, r *http.Request) {
		if a := core.Actor(r.Context()); a != "ctl:root" && a != "ctl" {
			http.Error(w, "only root (warden harden) sends harden results", http.StatusForbidden)
			return
		}
		var in struct {
			Result string `json:"result"`
			Backup string `json:"backup"`
			Title  string `json:"title"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
			badRequest(w, err)
			return
		}
		write(w, map[string]bool{"recorded": true}, e.SubmitHarden(in.Result, in.Backup, in.Title))
	})
	// What `warden harden apply` would write for the configured sshd and
	// sysctl auditors' findings (F1), audited now: the store keeps no fixes.
	// It only reads files; apply stays a root command. A file the daemon
	// can't read is listed in partial.
	mux.HandleFunc("GET /v1/harden/plan", func(w http.ResponseWriter, r *http.Request) {
		fs, ok, err := e.HardenFindings(r.Context())
		if err != nil {
			write(w, nil, err)
			return
		}
		out := map[string]any{"auditors": ok}
		if ok {
			p, err := harden.Build(hardenRootFor(e.Config()), fs, e.Now())
			if err != nil {
				write(w, nil, err)
				return
			}
			if p.Entries == nil {
				p.Entries = []harden.Entry{}
			}
			out["plan"] = p
		}
		write(w, out, nil)
	})
	// YARA file scanning's last run, its unrun packs and its queue (I7a).
	mux.HandleFunc("GET /v1/scan/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, e.ScanStatus(), nil)
	})
	// warden-scan-queue.service takes the paths source.fswatch saw written
	// (I8b). Taking removes them from the queue.
	mux.HandleFunc("POST /v1/scan/queue", func(w http.ResponseWriter, r *http.Request) {
		paths, err := e.TakeScanQueue()
		if paths == nil {
			paths = []string{}
		}
		write(w, map[string][]string{"paths": paths}, err)
	})
	// warden-scan.service runs the pending YARA drafts over scan.roots (their
	// clean scan, I8c) and reports how many files each matched.
	mux.HandleFunc("GET /v1/scan/drafts", func(w http.ResponseWriter, r *http.Request) {
		ds, err := e.PendingScanDrafts(r.Context())
		write(w, map[string]any{"drafts": ds}, err)
	})
	mux.HandleFunc("GET /v1/findings", func(w http.ResponseWriter, r *http.Request) {
		run, fs, err := st.LatestFindings(r.Context(), "")
		if err != nil {
			write(w, nil, err)
			return
		}
		out := map[string]any{"run_id": run, "findings": emptyIfNil(fs)}
		// The analyst's summary, only when it belongs to this run.
		if n, err := e.LastAuditNote(r.Context()); err == nil && n != nil && run != "" && n.RunID == run {
			out["summary"] = n
		}
		if run != "" {
			if prevRun, prev, err := st.LatestFindings(r.Context(), run); err == nil && prevRun != "" {
				added, resolved := report.DiffFindings(prev, fs)
				out["previous_run_id"], out["added"], out["resolved"] = prevRun, emptyIfNil(added), emptyIfNil(resolved)
			}
		}
		write(w, out, nil)
	})
	return mux
}

// hardenRoot is the file system GET /v1/harden/plan reads when auditor.sshd
// reads the host's own sshd_config; tests replace it.
var hardenRoot = "/"

// hardenRootFor is the root the plan reads: the folder auditor.sshd's path
// sits in when it ends in etc/ssh/sshd_config (a test or dev tree, as
// `warden harden plan --root` sets it), else hardenRoot. The plan then checks
// overrides in the same files the auditor read.
func hardenRootFor(c *config.Config) string {
	for i := range c.Auditors {
		sp := &c.Auditors[i]
		if sp.Module != "auditor.sshd" || sp.Config.Kind == 0 {
			continue
		}
		var o struct {
			Path string `yaml:"path"`
		}
		if sp.Config.Decode(&o) != nil {
			continue
		}
		if root, ok := strings.CutSuffix(filepath.ToSlash(o.Path), "/etc/ssh/sshd_config"); ok && root != "" {
			return filepath.FromSlash(root)
		}
	}
	return hardenRoot
}

// EvidenceView is the response of GET /v1/incidents/{id}/evidence.
type EvidenceView struct {
	Evidence *evidence.Evidence `json:"evidence"`
	// Hash identifies these facts; the analyst skips an incident whose
	// evidence hash has not changed since its last assessment.
	Hash string `json:"hash"`
	// AssessedHash is the hash of the evidence the current assessment was
	// made on, when there is one.
	AssessedHash string `json:"assessed_hash,omitempty"`
}

// Client calls the control API over a unix socket.
type Client struct {
	hc *http.Client
}

func NewClient(socket string) *Client {
	return &Client{hc: &http.Client{
		Timeout: 10 * time.Minute, // audits can take a while
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}},
	}}
}

// Do performs a request and decodes JSON into out (if non-nil).
func (c *Client) Do(ctx context.Context, method, path string, q url.Values, out any) error {
	return c.DoBody(ctx, method, path, q, nil, out)
}

// DoBody is Do with a request body.
func (c *Client) DoBody(ctx context.Context, method, path string, q url.Values, body io.Reader, out any) error {
	u := "http://warden" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("daemon unreachable (is wardend running and do you have access to its socket?): %w", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return fmt.Errorf("%s: %s", resp.Status, e.Error)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}
