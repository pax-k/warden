// Package webhook posts reports to an HTTP endpoint (Slack, Discord, or raw JSON).
package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() { module.Register("notifier.webhook", func() module.Module { return &Notifier{} }) }

type config struct {
	URL         string            `yaml:"url"`
	URLEnv      string            `yaml:"url_env"` // read the URL from this env var instead (keeps secrets out of config)
	Format      string            `yaml:"format"`  // slack | discord | json
	MinSeverity model.Severity    `yaml:"min_severity"`
	Retries     int               `yaml:"retries"`
	Headers     map[string]string `yaml:"headers"`
}

type Notifier struct {
	cfg    config
	client *http.Client
}

func (n *Notifier) Provision(_ context.Context, _ module.Deps, c module.Config) error {
	n.cfg = config{Format: "json", Retries: 3}
	if err := c.Decode(&n.cfg); err != nil {
		return err
	}
	if n.cfg.URLEnv != "" {
		n.cfg.URL = os.Getenv(n.cfg.URLEnv)
	}
	if n.cfg.URL == "" {
		return errors.New("notifier.webhook: url or url_env is required")
	}
	switch n.cfg.Format {
	case "slack", "discord", "json":
	default:
		return fmt.Errorf("notifier.webhook: unknown format %q", n.cfg.Format)
	}
	n.client = &http.Client{Timeout: 10 * time.Second}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// Body renders the payload for the configured format.
func (n *Notifier) Body(r model.Report) ([]byte, error) {
	text := "*" + r.Title + "*\n```\n" + truncate(r.Body, 3500) + "\n```"
	switch n.cfg.Format {
	case "slack":
		return json.Marshal(map[string]string{"text": text})
	case "discord":
		return json.Marshal(map[string]string{"content": truncate("**"+r.Title+"**\n```\n"+r.Body+"\n```", 1990)})
	default:
		return json.Marshal(r)
	}
}

func (n *Notifier) Notify(ctx context.Context, r model.Report) error {
	if r.Severity < n.cfg.MinSeverity && r.Kind != model.ReportApproval {
		return nil
	}
	body, err := n.Body(r)
	if err != nil {
		return err
	}
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		err = n.post(ctx, body)
		if err == nil || attempt >= n.cfg.Retries {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
}

func (n *Notifier) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "warden")
	for k, v := range n.cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}
