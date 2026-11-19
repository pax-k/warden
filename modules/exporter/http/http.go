// Package http ships OCSF records to a SIEM over HTTP: JSON lines, the Splunk
// HTTP Event Collector, or the Elasticsearch bulk API (with ECS fields next to
// the OCSF record, and the record id as document id, so retries do not
// duplicate).
package http

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("exporter.http", func() module.Module { return &Exporter{} })
	module.DeclareSends("exporter.http", module.SendsHost, "the configured SIEM endpoint (OCSF incidents, actions and findings)")
}

type config struct {
	URL        string            `yaml:"url"`
	Format     string            `yaml:"format"`      // json_lines (default) | splunk_hec | elastic_bulk
	TokenEnv   string            `yaml:"token_env"`   // environment variable with the token
	AuthScheme string            `yaml:"auth_scheme"` // default Bearer; Splunk for splunk_hec
	Index      string            `yaml:"index"`       // elastic_bulk index (default warden-ocsf); splunk index
	Headers    map[string]string `yaml:"headers"`
	Timeout    time.Duration     `yaml:"timeout"`
	// CAFile pins the server's CA (a warden-hub with its own certificate):
	// only certificates it signed are accepted. Empty uses the system roots.
	CAFile string `yaml:"ca_file"`
}

// Exporter implements module.Exporter.
type Exporter struct {
	cfg    config
	client *http.Client
	host   string
}

func (x *Exporter) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Format: "json_lines", Timeout: 20 * time.Second}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if !strings.HasPrefix(cfg.URL, "https://") && !strings.HasPrefix(cfg.URL, "http://") {
		return errors.New("exporter.http: url must be http(s)://")
	}
	switch cfg.Format {
	case "json_lines", "elastic_bulk":
	case "splunk_hec":
		if cfg.AuthScheme == "" {
			cfg.AuthScheme = "Splunk"
		}
	default:
		return fmt.Errorf("exporter.http: format must be json_lines, splunk_hec or elastic_bulk")
	}
	if cfg.AuthScheme == "" {
		cfg.AuthScheme = "Bearer"
	}
	if cfg.Format == "elastic_bulk" && cfg.Index == "" {
		cfg.Index = "warden-ocsf"
	}
	if cfg.TokenEnv != "" && os.Getenv(cfg.TokenEnv) == "" {
		return fmt.Errorf("exporter.http: token_env %s is not set", cfg.TokenEnv)
	}
	client := &http.Client{Timeout: cfg.Timeout}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return fmt.Errorf("exporter.http: ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("exporter.http: ca_file %s holds no PEM certificate", cfg.CAFile)
		}
		if !strings.HasPrefix(cfg.URL, "https://") {
			return errors.New("exporter.http: ca_file needs an https:// url")
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	x.cfg, x.client, x.host = cfg, client, d.Host
	return nil
}

func ecs(r module.ExportRecord) map[string]any {
	o := r.OCSF
	doc := map[string]any{"@timestamp": r.Time.UTC().Format(time.RFC3339Nano), "ocsf": o,
		"event": map[string]any{"module": "warden", "id": r.ID, "kind": "event", "dataset": fmt.Sprintf("warden.%v", o["class_uid"])}}
	ev := doc["event"].(map[string]any)
	switch o["class_uid"] {
	case 2004, 2003:
		ev["kind"] = "alert"
	}
	if m, ok := o["message"].(string); ok {
		doc["message"] = m
	}
	if fi, ok := o["finding_info"].(map[string]any); ok {
		doc["rule"] = map[string]any{"name": fi["title"], "id": fi["uid"]}
	}
	for _, k := range []string{"src_endpoint"} {
		if ep, ok := o[k].(map[string]any); ok {
			doc["source"] = map[string]any{"ip": ep["ip"]}
		}
	}
	if evs, ok := o["evidences"].([]any); ok && len(evs) > 0 {
		if e0, ok := evs[0].(map[string]any); ok {
			if ep, ok := e0["src_endpoint"].(map[string]any); ok {
				doc["source"] = map[string]any{"ip": ep["ip"]}
			}
		}
	}
	return doc
}

// Body builds the request body for a batch (exported for tests).
func (x *Exporter) Body(batch []module.ExportRecord) ([]byte, string, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	switch x.cfg.Format {
	case "splunk_hec":
		for _, r := range batch {
			ev := map[string]any{"time": float64(r.Time.UnixMilli()) / 1000, "host": x.host, "source": "warden", "sourcetype": "ocsf:warden", "event": r.OCSF}
			if x.cfg.Index != "" {
				ev["index"] = x.cfg.Index
			}
			if err := enc.Encode(ev); err != nil {
				return nil, "", err
			}
		}
		return b.Bytes(), "application/json", nil
	case "elastic_bulk":
		for _, r := range batch {
			if err := enc.Encode(map[string]any{"create": map[string]any{"_index": x.cfg.Index, "_id": r.ID}}); err != nil {
				return nil, "", err
			}
			if err := enc.Encode(ecs(r)); err != nil {
				return nil, "", err
			}
		}
		return b.Bytes(), "application/x-ndjson", nil
	}
	for _, r := range batch {
		if err := enc.Encode(r.OCSF); err != nil {
			return nil, "", err
		}
	}
	return b.Bytes(), "application/x-ndjson", nil
}

func (x *Exporter) Export(ctx context.Context, batch []module.ExportRecord) error {
	body, ct, err := x.Body(batch)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, x.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("User-Agent", "warden-exporter/1")
	for k, v := range x.cfg.Headers {
		req.Header.Set(k, v)
	}
	if x.cfg.TokenEnv != "" {
		req.Header.Set("Authorization", x.cfg.AuthScheme+" "+os.Getenv(x.cfg.TokenEnv))
	}
	resp, err := x.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("exporter.http: %s: %.200s", resp.Status, rb)
	}
	if x.cfg.Format == "elastic_bulk" {
		return bulkErrors(rb)
	}
	return nil
}

// bulkErrors fails the batch when an item failed for a reason other than
// "already exists" (409: a retried batch, deduplicated by _id).
func bulkErrors(b []byte) error {
	var r struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  any `json:"error"`
		} `json:"items"`
	}
	if json.Unmarshal(b, &r) != nil || !r.Errors {
		return nil
	}
	for _, it := range r.Items {
		for _, v := range it {
			if v.Status/100 != 2 && v.Status != http.StatusConflict {
				return fmt.Errorf("exporter.http: elastic bulk item failed (%d): %v", v.Status, v.Error)
			}
		}
	}
	return nil
}
