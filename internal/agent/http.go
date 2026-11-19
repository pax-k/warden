package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/pax-k/warden/internal/chat"
	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/module"
)

// Start provisions the agent from cfg.Agent and hands incidents to it when
// it is proactive and configured. A provider that fails to start leaves the
// agent "not configured"; the daemon runs on. It returns the agent (never
// nil) so its endpoints always answer.
func Start(ctx context.Context, e *core.Engine, cfg *config.Config, log *slog.Logger) *Agent {
	if log == nil {
		log = slog.Default()
	}
	var svc *chat.Service
	idle := ""
	if cfg.Agent.Proactive() {
		p, err := core.Provision[module.Chat](ctx, cfg.Agent.ModuleSpec, module.Deps{Log: log, Host: cfg.Host, Name: cfg.Agent.DisplayName()})
		switch {
		case err != nil:
			idle = "provider failed to start: " + err.Error()
			log.Error("agent not configured", "err", err)
		default:
			if i, ok := p.(module.Idler); ok && i.Idle() != "" {
				idle = i.Idle()
			} else {
				svc = chat.NewWith(e, p, cfg.Agent.DisplayName(), cfg.Chat, log)
			}
		}
	}
	a := New(ctx, e, cfg.Agent, svc, idle, log)
	go func() {
		a.Start(ctx)
		<-ctx.Done()
		a.Wait()
	}()
	return a
}

// Register adds the agent endpoints to the control API (warden ctl agent;
// the dashboard's inbox in A1b).
func (a *Agent) Register(mux *http.ServeMux) {
	st := a.e.Store()
	mux.HandleFunc("GET /v1/agent", func(w http.ResponseWriter, r *http.Request) {
		total, by := a.e.Ledger().Used()
		writeJSON(w, map[string]any{"level": a.cfg.Level, "configured": a.active(), "why": a.why(), "paused": a.Paused(),
			"daily_token_budget": a.cfg.DailyTokenBudget, "tokens_today": total, "tokens_by": by}, nil)
	})
	mux.HandleFunc("GET /v1/agent/inbox", func(w http.ResponseWriter, r *http.Request) {
		state := r.URL.Query().Get("state")
		if state == "" {
			state = store.ItemOpen
		} else if state == "all" {
			state = ""
		}
		v, err := st.Items(r.Context(), state, intParam(r, "limit"))
		writeJSON(w, nonNil(v), err)
	})
	mux.HandleFunc("GET /v1/agent/items/{id}", func(w http.ResponseWriter, r *http.Request) {
		it, err := st.Item(r.Context(), r.PathValue("id"))
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		out := map[string]any{"item": it}
		if it.RunID != "" {
			if run, err := st.Run(r.Context(), it.RunID); err == nil {
				out["run"] = run
			}
		}
		writeJSON(w, out, nil)
	})
	mux.HandleFunc("POST /v1/agent/items/{id}/dismiss", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Reason string `json:"reason"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil {
			writeJSON(w, nil, badInput{err})
			return
		}
		if err := a.Dismiss(r.Context(), r.PathValue("id"), in.Reason); err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				err = badInput{err}
			}
			writeJSON(w, nil, err)
			return
		}
		writeJSON(w, map[string]string{"status": "dismissed"}, nil)
	})
	mux.HandleFunc("GET /v1/agent/runs", func(w http.ResponseWriter, r *http.Request) {
		v, err := st.Runs(r.Context(), r.URL.Query().Get("job"), intParam(r, "limit"))
		writeJSON(w, nonNil(v), err)
	})
	mux.HandleFunc("POST /v1/agent/run", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Job string `json:"job"`
			Ref string `json:"ref"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&in); err != nil || in.Job == "" {
			writeJSON(w, nil, badInput{errors.New("job is required")})
			return
		}
		run, err := a.RunNow(r.Context(), in.Job, in.Ref)
		if run.ID != "" {
			// The run is the answer even when it failed or was skipped.
			writeJSON(w, run, nil)
			return
		}
		writeJSON(w, nil, err)
	})
	mux.HandleFunc("POST /v1/agent/pause", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"paused": true}, a.Pause(r.Context()))
	})
	mux.HandleFunc("POST /v1/agent/resume", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"paused": false}, a.Resume(r.Context()))
	})
}

type badInput struct{ error }

func writeJSON(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := http.StatusInternalServerError
		var bi badInput
		switch {
		case errors.Is(err, store.ErrNotFound):
			code = http.StatusNotFound
		case errors.As(err, &bi), errors.Is(err, ErrUnknownJob):
			code = http.StatusBadRequest
		case errors.Is(err, ErrNotConfigured), errors.Is(err, ErrPaused), errors.Is(err, ErrBudget):
			code = http.StatusConflict
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func intParam(r *http.Request, name string) int {
	n, _ := strconv.Atoi(r.URL.Query().Get(name))
	return n
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}
