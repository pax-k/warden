package otlp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func TestOTLP(t *testing.T) {
	var body map[string]any
	var path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &body)
	}))
	defer srv.Close()
	var n yaml.Node
	yaml.Unmarshal([]byte("endpoint: "+srv.URL+"/v1/logs\n"), &n)
	x := &Exporter{}
	if err := x.Provision(context.Background(), module.Deps{Host: "web1"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	rec := module.ExportRecord{ID: "f1@t", Time: time.Unix(1_800_000_000, 0), OCSF: map[string]any{"class_uid": 2003, "severity_id": 4}}
	if err := x.Export(context.Background(), []module.ExportRecord{rec}); err != nil {
		t.Fatal(err)
	}
	rl := body["resourceLogs"].([]any)[0].(map[string]any)
	lr := rl["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	if path != "/v1/logs" || lr["timeUnixNano"] != "1800000000000000000" || lr["severityText"] != "ERROR" || lr["body"].(map[string]any)["stringValue"] != `{"class_uid":2003,"severity_id":4}` {
		t.Fatalf("otlp: %s %+v", path, lr)
	}
}
