package chat

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func watchTool() tool {
	return tool{
		write:     true,
		available: func(s *Service) bool { return s.watches != nil },
		ChatTool: module.ChatTool{Name: "create_watch", Description: "Create a watch: a saved condition (\"at least N matching events within a time window\") that the dashboard shows and flags when it is met. Use it when the operator asks to keep an eye on something, such as an address, a user name or a kind of request. A watch only observes: it never blocks anything, and it does not send notifications unless the operator switches that on for it in the dashboard. Give at least one filter.",
			Schema: obj([]string{"name", "window_minutes", "threshold"}, map[string]any{
				"name":           str("Short label shown on the dashboard, e.g. \"Logins as deploy\"."),
				"kind":           str("Event kind to match exactly, e.g. auth.fail or http.req."),
				"src_ip":         str("Source IP address to match exactly."),
				"user":           str("User name to match exactly."),
				"text":           str("Case-insensitive substring of the raw log line."),
				"window_minutes": num("Length of the sliding window in minutes (1 to 1440)."),
				"threshold":      num("Flag the watch when at least this many matching events fall inside the window."),
				"severity":       map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}, "description": "How serious a firing is. Default medium."},
			})},
		run: func(ctx context.Context, s *Service, input json.RawMessage) (toolResult, error) {
			var in struct {
				Name          string `json:"name"`
				Kind          string `json:"kind"`
				SrcIP         string `json:"src_ip"`
				User          string `json:"user"`
				Text          string `json:"text"`
				WindowMinutes int    `json:"window_minutes"`
				Threshold     int    `json:"threshold"`
				Severity      string `json:"severity"`
			}
			if err := decode(input, &in); err != nil {
				return toolResult{}, err
			}
			if s.watches == nil {
				return toolResult{}, errors.New("watches are not available on this daemon")
			}
			sev := model.SevMedium
			if in.Severity != "" {
				v, ok := model.ParseSeverity(in.Severity)
				if !ok {
					return toolResult{}, fmt.Errorf("unknown severity %q", in.Severity)
				}
				sev = v
			}
			w, err := s.watches.CreateWatch(ctx, store.Watch{Name: in.Name, By: "chat:" + s.name, Severity: sev,
				Query:  store.WatchQuery{Kind: in.Kind, SrcIP: in.SrcIP, User: in.User, Text: in.Text},
				Window: time.Duration(in.WindowMinutes) * time.Minute, Threshold: in.Threshold})
			if errors.Is(err, core.ErrInvalid) {
				return toolResult{}, err
			}
			if err != nil {
				return toolResult{}, err
			}
			out := map[string]any{"watch_id": w.ID, "name": w.Name, "status": "created", "notifications": "off (the operator can switch them on in the dashboard)"}
			return toolResult{Content: plain(out), Summary: w.Name, Card: &Card{Type: "watch", ID: w.ID}}, nil
		},
	}
}
