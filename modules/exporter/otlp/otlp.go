// Package otlp ships OCSF records as OpenTelemetry logs (OTLP/HTTP, JSON
// encoding) to a collector, which forwards them to most backends.
package otlp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/internal/export"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("exporter.otlp", func() module.Module { return &Exporter{} })
	module.DeclareSends("exporter.otlp", module.SendsHost, "the configured OTLP collector (OCSF incidents, actions and findings)")
}

type config struct {
	Endpoint string            `yaml:"endpoint"` // default http://127.0.0.1:4318/v1/logs
	Headers  map[string]string `yaml:"headers"`
	Timeout  time.Duration     `yaml:"timeout"`
}

// Exporter implements module.Exporter.
type Exporter struct {
	cfg    config
	client *http.Client
	host   string
}

func (x *Exporter) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Endpoint: "http://127.0.0.1:4318/v1/logs", Timeout: 20 * time.Second}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if !strings.HasPrefix(cfg.Endpoint, "http://") && !strings.HasPrefix(cfg.Endpoint, "https://") {
		return errors.New("exporter.otlp: endpoint must be http(s)://…/v1/logs")
	}
	x.cfg, x.client, x.host = cfg, &http.Client{Timeout: cfg.Timeout}, d.Host
	return nil
}

func str(k, v string) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
}

// otelSeverity maps OCSF severity_id to OpenTelemetry severity numbers.
var otelSeverity = map[string][2]any{"1": {9, "INFO"}, "2": {10, "INFO2"}, "3": {13, "WARN"}, "4": {17, "ERROR"}, "5": {21, "FATAL"}}

// Body builds the OTLP/HTTP JSON request (exported for tests).
func (x *Exporter) Body(batch []module.ExportRecord) ([]byte, error) {
	recs := make([]any, 0, len(batch))
	for _, r := range batch {
		body, err := json.Marshal(r.OCSF)
		if err != nil {
			return nil, err
		}
		sev, ok := otelSeverity[fmt.Sprint(r.OCSF["severity_id"])]
		if !ok {
			sev = [2]any{9, "INFO"}
		}
		recs = append(recs, map[string]any{
			"timeUnixNano":   strconv.FormatInt(r.Time.UnixNano(), 10),
			"severityNumber": sev[0], "severityText": sev[1],
			"body":       map[string]any{"stringValue": string(body)},
			"attributes": []any{str("ocsf.class_uid", fmt.Sprint(r.OCSF["class_uid"])), str("ocsf.version", export.OCSFVersion), str("warden.record_id", r.ID)},
		})
	}
	return json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []any{str("service.name", "warden"), str("host.name", x.host)}},
		"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": "warden"}, "logRecords": recs}},
	}}})
}

func (x *Exporter) Export(ctx context.Context, batch []module.ExportRecord) error {
	b, err := x.Body(batch)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.cfg.Endpoint, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range x.cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := x.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("exporter.otlp: %s: %.200s", resp.Status, rb)
	}
	return nil
}
