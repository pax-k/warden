package chat

import (
	"context"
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
		w.WriteHeader(statusOf(err))
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func statusOf(err error) int {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, core.ErrConflict):
		return http.StatusConflict
	case errors.Is(err, core.ErrUnavailable):
		return http.StatusServiceUnavailable
	case errors.Is(err, ErrInput):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

// RegisterDisabled serves the chat endpoints when chat is off, so the UI can
// tell "disabled" from "broken".
func RegisterDisabled(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/chat", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"enabled": false}, nil)
	})
	mux.HandleFunc("/v1/chat/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, nil, fmt.Errorf("%w: chat is not enabled in the config", core.ErrUnavailable))
	})
}

// Register adds the chat endpoints to the control API.
func (s *Service) Register(mux *http.ServeMux) {
	st := s.e.Store()
	mux.HandleFunc("GET /v1/chat", func(w http.ResponseWriter, r *http.Request) {
		used, limit, err := s.Budget(r.Context())
		writeJSON(w, map[string]any{"enabled": true, "provider": s.name, "tokens_used_today": used, "daily_token_budget": limit}, err)
	})
	mux.HandleFunc("GET /v1/chat/conversations", func(w http.ResponseWriter, r *http.Request) {
		cs, err := st.ListConversations(r.Context(), 50)
		if cs == nil {
			cs = []store.Conversation{}
		}
		writeJSON(w, cs, err)
	})
	mux.HandleFunc("POST /v1/chat/conversations", func(w http.ResponseWriter, r *http.Request) {
		c, err := s.Create(r.Context())
		writeJSON(w, c, err)
	})
	mux.HandleFunc("GET /v1/chat/conversations/{id}", func(w http.ResponseWriter, r *http.Request) {
		c, err := st.GetConversation(r.Context(), r.PathValue("id"))
		if err != nil {
			writeJSON(w, nil, err)
			return
		}
		msgs, err := st.ChatMessages(r.Context(), c.ID)
		if msgs == nil {
			msgs = []store.ChatRow{}
		}
		writeJSON(w, map[string]any{"conversation": c, "messages": msgs}, err)
	})
	mux.HandleFunc("DELETE /v1/chat/conversations/{id}", func(w http.ResponseWriter, r *http.Request) {
		err := st.DeleteConversation(r.Context(), r.PathValue("id"))
		writeJSON(w, map[string]bool{"deleted": err == nil}, err)
	})
	mux.HandleFunc("POST /v1/chat/conversations/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if _, err := st.GetConversation(r.Context(), r.PathValue("id")); err != nil {
			writeJSON(w, nil, err)
			return
		}
		writeJSON(w, map[string]bool{"cancelled": s.Cancel(r.PathValue("id"))}, nil)
	})
	mux.HandleFunc("POST /v1/chat/conversations/{id}/messages", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Text    string       `json:"text"`
			Context *PageContext `json:"context"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, nil, fmt.Errorf("%w: %v", ErrInput, err))
			return
		}
		s.stream(w, r, r.PathValue("id"), body.Text, body.Context)
	})
}

// stream answers one message as Server-Sent Events. Errors before the first
// event are plain JSON with a status code; later ones arrive as an "error"
// event, because the response has already started.
func (s *Service) stream(w http.ResponseWriter, r *http.Request, convID, text string, page *PageContext) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	started := false
	start := func() {
		if started {
			return
		}
		started = true
		h := w.Header()
		h.Set("Content-Type", "text/event-stream")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Accel-Buffering", "no")
		w.WriteHeader(http.StatusOK)
	}
	emit := func(ev Event) {
		start()
		b, err := json.Marshal(ev)
		if err != nil {
			return
		}
		fmt.Fprintf(w, "data: %s\n\n", b)
		_ = rc.Flush()
	}
	err := s.Send(r.Context(), convID, text, page, emit)
	if err == nil {
		return
	}
	if r.Context().Err() != nil {
		return // the browser went away; nobody to report to
	}
	if errors.Is(err, context.Canceled) {
		// Stopped through the cancel endpoint: tell the open stream.
		emit(Event{Type: "done", Stop: "cancelled"})
		return
	}
	if code := statusOf(err); code >= 500 {
		s.log.Warn("chat turn failed", "conversation", convID, "err", err)
	}
	if !started {
		writeJSON(w, nil, err)
		return
	}
	emit(Event{Type: "error", Message: err.Error()})
}
