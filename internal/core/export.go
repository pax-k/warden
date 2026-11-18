package core

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Exports (ADR 0008 §5): conclusions, not raw events, go to SIEMs as OCSF.
// The engine writes changes to the store's outbox (only when exporters are
// configured) and one goroutine per exporter ships them past a persisted
// cursor, at least once, never blocking the pipeline.

type namedExporter struct {
	name string
	x    module.Exporter
	mu   sync.Mutex
	ok   time.Time // last successful batch
	err  string
}

const (
	exportBatch    = 500
	exportEvery    = 5 * time.Second
	exportMaxWait  = 5 * time.Minute
	outboxMaxAge   = 7 * 24 * time.Hour
	exportStaleFor = 15 * time.Minute
)

type outboxAction struct {
	Action   model.Action `json:"action"`
	Decision string       `json:"decision,omitempty"`
}

type outboxFinding struct {
	Finding  model.Finding `json:"finding"`
	Resolved bool          `json:"resolved"`
}

// toOutbox records incident and action changes for exporters.
func (e *Engine) toOutbox(typ string, data any) {
	if len(e.exporters) == 0 || e.store == nil {
		return
	}
	var kind, ref string
	var v any
	switch typ {
	case UpdateIncident:
		inc, ok := data.(model.Incident)
		if !ok {
			return
		}
		kind, ref, v = "incident", inc.ID, inc // the latest copy replaces earlier ones
	case UpdateAction:
		switch a := data.(type) {
		case model.Action:
			kind, v = "action", outboxAction{Action: a}
		case store.ActionRow:
			kind, v = "action", outboxAction{Action: a.Action, Decision: a.Decision}
		default:
			return
		}
	default:
		return
	}
	b, err := json.Marshal(v)
	if err == nil {
		err = e.store.AppendOutbox(context.Background(), kind, ref, e.clock.Now(), b)
	}
	if err != nil {
		e.Metrics.Inc("warden_export_outbox_errors_total")
		e.log.Error("export outbox", "err", err)
	}
}

func (e *Engine) outboxFinding(ctx context.Context, f model.Finding, resolved bool, at time.Time) {
	if len(e.exporters) == 0 {
		return
	}
	b, _ := json.Marshal(outboxFinding{Finding: f, Resolved: resolved})
	if err := e.store.AppendOutbox(ctx, "finding", "", at, b); err != nil {
		e.log.Error("export outbox", "err", err)
	}
}

// records maps outbox rows to OCSF.
func (e *Engine) records(rows []store.OutboxRow) []module.ExportRecord {
	out := make([]module.ExportRecord, 0, len(rows))
	for _, r := range rows {
		switch r.Kind {
		case "incident":
			var inc model.Incident
			if json.Unmarshal(r.Data, &inc) == nil {
				out = append(out, export.Incident(inc, e.cfg.Host, e.version, len(inc.Signals) <= 1))
			}
		case "action":
			var a outboxAction
			if json.Unmarshal(r.Data, &a) == nil {
				out = append(out, export.Action(a.Action, a.Decision, e.cfg.Host, e.version, r.Time))
			}
		case "finding":
			var f outboxFinding
			if json.Unmarshal(r.Data, &f) == nil {
				out = append(out, export.Finding(f.Finding, f.Resolved, e.cfg.Host, e.version, r.Time))
			}
		}
	}
	return out
}

func cursorKey(name string) string { return "export_cursor:" + name }

func (e *Engine) cursor(ctx context.Context, name string) int64 {
	v, ok, err := e.store.GetState(ctx, cursorKey(name))
	if err != nil || !ok {
		return 0
	}
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

// exportOnce ships one batch; it reports whether there was anything to send.
func (e *Engine) exportOnce(ctx context.Context, x *namedExporter) (bool, error) {
	cur := e.cursor(ctx, x.name)
	rows, err := e.store.OutboxAfter(ctx, cur, exportBatch)
	if err != nil || len(rows) == 0 {
		return false, err
	}
	recs := e.records(rows)
	if len(recs) > 0 {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err = x.x.Export(cctx, recs)
		cancel()
		if err != nil {
			return true, err
		}
	}
	last := rows[len(rows)-1].Seq
	if err := e.store.SetState(ctx, cursorKey(x.name), strconv.FormatInt(last, 10)); err != nil {
		return true, err
	}
	e.Metrics.Add(fmt.Sprintf(`warden_export_records_total{exporter=%q}`, x.name), uint64(len(recs)))
	return true, nil
}

func (e *Engine) exportLoop(ctx context.Context, x *namedExporter) {
	wait := exportEvery
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		for {
			more, err := e.exportOnce(ctx, x)
			x.mu.Lock()
			if err != nil {
				x.err = err.Error()
			} else {
				x.ok, x.err = e.clock.Now(), ""
			}
			x.mu.Unlock()
			if err != nil {
				e.Metrics.Inc(fmt.Sprintf(`warden_export_errors_total{exporter=%q}`, x.name))
				e.log.Warn("export failed; will retry", "exporter", x.name, "err", err)
				wait = min(wait*2, exportMaxWait)
				break
			}
			wait = exportEvery
			if !more || ctx.Err() != nil {
				break
			}
		}
	}
}

// pruneOutbox drops rows every exporter has sent, and rows older than a week.
func (e *Engine) pruneOutbox(ctx context.Context, now time.Time) {
	if len(e.exporters) == 0 {
		return
	}
	minCur := int64(-1)
	for _, x := range e.exporters {
		if c := e.cursor(ctx, x.name); minCur < 0 || c < minCur {
			minCur = c
		}
	}
	lost, err := e.store.PruneOutbox(ctx, minCur, now.Add(-outboxMaxAge))
	if err != nil {
		e.log.Error("prune outbox", "err", err)
		return
	}
	if lost > 0 {
		e.Metrics.Add("warden_export_outbox_expired_total", uint64(lost))
		e.log.Warn("export outbox: records older than a week were never sent and are dropped", "count", lost)
	}
}

func (e *Engine) exportHealth() HealthItem {
	it := HealthItem{Component: "export", Status: HealthOK}
	for _, x := range e.exporters {
		x.mu.Lock()
		failing, since := x.err != "", x.ok
		msg := x.err
		x.mu.Unlock()
		if failing && (since.IsZero() || e.clock.Now().Sub(since) > exportStaleFor) {
			it.Status, it.Reason = HealthWarn, fmt.Sprintf("%s: %s", x.name, msg)
		}
	}
	return it
}
