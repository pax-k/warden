package webhook

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestSlackRetry(t *testing.T) {
	var calls atomic.Int32
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(500)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
	}))
	defer srv.Close()

	var n yaml.Node
	_ = yaml.Unmarshal([]byte("url: "+srv.URL+"\nformat: slack\nretries: 2"), &n)
	w := &Notifier{}
	if err := w.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	if err := w.Notify(context.Background(), model.Report{Title: "t", Body: "b", Severity: model.SevHigh}); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || got["text"] == "" {
		t.Fatalf("calls=%d payload=%v", calls.Load(), got)
	}
}
