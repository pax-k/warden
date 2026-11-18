package drafts

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
)

func writeJSON(w http.ResponseWriter, v any, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		code := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrNotFound):
			code = http.StatusNotFound
		case errors.Is(err, core.ErrConflict):
			code = http.StatusConflict
		case errors.Is(err, ErrInput):
			code = http.StatusBadRequest
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

// Register adds the rule-draft endpoints to the control API.
func (s *Service) Register(mux *http.ServeMux) {
	st := s.e.Store()
	type body struct {
		YAML      string `json:"yaml"`
		Rationale string `json:"rationale"`
		Lookback  string `json:"lookback"`
	}
	read := func(w http.ResponseWriter, r *http.Request) (body, bool) {
		var b body
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			writeJSON(w, nil, fmt.Errorf("%w: %v", ErrInput, err))
			return b, false
		}
		return b, true
	}
	mux.HandleFunc("GET /v1/drafts", func(w http.ResponseWriter, r *http.Request) {
		ds, err := st.ListDrafts(r.Context(), r.URL.Query().Get("status"), 200)
		if ds == nil {
			ds = []store.RuleDraft{}
		}
		writeJSON(w, ds, err)
	})
	mux.HandleFunc("GET /v1/drafts/{id}", func(w http.ResponseWriter, r *http.Request) {
		d, err := st.GetDraft(r.Context(), r.PathValue("id"))
		writeJSON(w, d, err)
	})
	mux.HandleFunc("POST /v1/drafts", func(w http.ResponseWriter, r *http.Request) {
		b, ok := read(w, r)
		if !ok {
			return
		}
		d, err := s.Create(r.Context(), b.YAML, b.Rationale, "operator")
		writeJSON(w, d, err)
	})
	mux.HandleFunc("POST /v1/drafts/simulate", func(w http.ResponseWriter, r *http.Request) {
		b, ok := read(w, r)
		if !ok {
			return
		}
		var lookback time.Duration
		if b.Lookback != "" {
			var err error
			if lookback, err = time.ParseDuration(b.Lookback); err != nil {
				writeJSON(w, nil, fmt.Errorf("%w: bad lookback %q", ErrInput, b.Lookback))
				return
			}
		}
		res, err := s.Simulate(r.Context(), b.YAML, lookback)
		writeJSON(w, res, err)
	})
	mux.HandleFunc("POST /v1/drafts/{id}/approve", func(w http.ResponseWriter, r *http.Request) {
		d, err := s.Approve(r.Context(), r.PathValue("id"))
		writeJSON(w, d, err)
	})
	mux.HandleFunc("POST /v1/drafts/{id}/reject", func(w http.ResponseWriter, r *http.Request) {
		d, err := s.Reject(r.Context(), r.PathValue("id"))
		writeJSON(w, d, err)
	})
	mux.HandleFunc("POST /v1/drafts/{id}/retire", func(w http.ResponseWriter, r *http.Request) {
		d, err := s.Retire(r.Context(), r.PathValue("id"))
		writeJSON(w, d, err)
	})
	// Promote an approved draft from monitor to enforce; ?mode=monitor
	// demotes it again.
	mux.HandleFunc("POST /v1/drafts/{id}/promote", func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if mode == "" {
			mode = store.ModeEnforce
		}
		d, err := s.Promote(r.Context(), r.PathValue("id"), mode)
		writeJSON(w, d, err)
	})
}
