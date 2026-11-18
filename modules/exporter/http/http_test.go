package http

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func provision(t *testing.T, cfg string) *Exporter {
	t.Helper()
	var n yaml.Node
	yaml.Unmarshal([]byte(cfg), &n)
	x := &Exporter{}
	if err := x.Provision(context.Background(), module.Deps{Host: "web1"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return x
}

var batch = []module.ExportRecord{{ID: "inc1@t", Time: time.Unix(1_800_000_000, 0), OCSF: map[string]any{
	"class_uid": 2004, "severity_id": 4, "message": "src_ip:198.51.100.7",
	"finding_info": map[string]any{"uid": "inc1", "title": "ssh-bruteforce"},
	"evidences":    []any{map[string]any{"src_endpoint": map[string]any{"ip": "198.51.100.7"}}},
}}}

func TestFormats(t *testing.T) {
	t.Setenv("HEC_TOKEN", "hec-secret")
	var gotAuth, gotCT, gotBody string
	status := http.StatusOK
	reply := `{"text":"Success","code":0}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotAuth, gotCT, gotBody = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(b)
		w.WriteHeader(status)
		w.Write([]byte(reply))
	}))
	defer srv.Close()

	hec := provision(t, "url: "+srv.URL+"\nformat: splunk_hec\ntoken_env: HEC_TOKEN\n")
	if err := hec.Export(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	var ev map[string]any
	json.Unmarshal([]byte(gotBody), &ev)
	if gotAuth != "Splunk hec-secret" || ev["sourcetype"] != "ocsf:warden" || ev["host"] != "web1" || ev["time"].(float64) != 1_800_000_000 {
		t.Fatalf("hec: %q %v", gotAuth, ev)
	}

	es := provision(t, "url: "+srv.URL+"/_bulk\nformat: elastic_bulk\n")
	reply = `{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}}]}`
	if err := es.Export(context.Background(), batch); err != nil {
		t.Fatalf("a 409 (already indexed) must count as delivered: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(gotBody), "\n")
	var meta, doc map[string]any
	json.Unmarshal([]byte(lines[0]), &meta)
	json.Unmarshal([]byte(lines[1]), &doc)
	if gotCT != "application/x-ndjson" || meta["create"].(map[string]any)["_id"] != "inc1@t" || doc["event"].(map[string]any)["kind"] != "alert" ||
		doc["source"].(map[string]any)["ip"] != "198.51.100.7" || doc["rule"].(map[string]any)["name"] != "ssh-bruteforce" || doc["ocsf"] == nil {
		t.Fatalf("elastic: %s", gotBody)
	}
	reply = `{"errors":true,"items":[{"create":{"status":400,"error":{"type":"mapper_parsing_exception"}}}]}`
	if err := es.Export(context.Background(), batch); err == nil {
		t.Fatal("a failed bulk item must fail the batch")
	}

	status = http.StatusServiceUnavailable
	if err := provision(t, "url: "+srv.URL).Export(context.Background(), batch); err == nil {
		t.Fatal("a 503 must fail the batch")
	}
}
