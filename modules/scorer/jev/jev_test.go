package jev

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/pkg/module"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../testdata/jev/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newScorer(t *testing.T, url, extra string) *Scorer {
	t.Helper()
	t.Setenv("WARDEN_TEST_JEV_KEY", "test-key")
	var n yaml.Node
	if err := yaml.Unmarshal([]byte("api_key_env: WARDEN_TEST_JEV_KEY\nbase_url: "+url+"\n"+extra), &n); err != nil {
		t.Fatal(err)
	}
	s := &Scorer{}
	if err := s.Provision(context.Background(), module.Deps{Name: "jev"}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	return s
}

func state(t *testing.T) module.ScorerState {
	return module.ScorerState{State: json.RawMessage(fixture(t, "bruteforce-state.json")), Hash: "h1"}
}

// The recorded live answer (jev-1.13.0, 2026-11-19) for an SSH brute force
// with a later success.
func TestScoreRecordedAnswer(t *testing.T) {
	var got request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("request %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.Write(fixture(t, "bruteforce-answer.json"))
	}))
	defer srv.Close()
	sc, err := newScorer(t, srv.URL, "").Score(context.Background(), state(t))
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != DefaultModel || len(got.Questions) != 5 || !strings.Contains(string(got.State), `"key_type":"src_ip"`) {
		t.Errorf("request: model %q, %d questions, state %s", got.Model, len(got.Questions), got.State)
	}
	if sc.ModelVersion != "jev-1.13.0" || sc.Model != DefaultModel || sc.QuestionsVersion != 1 || sc.StateHash != "h1" || !sc.Shadow || sc.By != "scorer:jev" {
		t.Errorf("scores meta: %+v", sc)
	}
	if sc.Verdict != "malicious" || sc.Confidence != 1 || sc.TokensIn != 1204 {
		t.Errorf("verdict %s %.2f tokens %d", sc.Verdict, sc.Confidence, sc.TokensIn)
	}
	mis := find(sc.Answers, "credential_misuse")
	if mis.Kind != "noul" || mis.Value != 0.83 || mis.Answer != "yes" {
		t.Errorf("credential_misuse %+v", mis)
	}
	urg := find(sc.Answers, "urgency")
	if urg.Kind != "score" || urg.Answer != "3" || urg.Probabilities["3"] != 0.93 || urg.Confidence == nil {
		t.Errorf("urgency %+v", urg)
	}
	if !strings.Contains(sc.Summary, "Likely credential attack (1.00).") || !strings.Contains(sc.Summary, "not written by a model") {
		t.Errorf("summary %q", sc.Summary)
	}
}

func TestRetryAfter(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("retry-after-ms", "50")
			w.WriteHeader(http.StatusTooManyRequests)
			w.Write([]byte(`{"detail":"rate limited"}`))
			return
		}
		w.Write(fixture(t, "bruteforce-answer.json"))
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := newScorer(t, srv.URL, "").Score(ctx, state(t)); err != nil || calls.Load() != 2 {
		t.Fatalf("after a 429 with retry-after-ms: %v, %d calls", err, calls.Load())
	}

	// A wait longer than the deadline is not waited for.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(529)
	}))
	defer slow.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), time.Second)
	defer cancel2()
	start := time.Now()
	_, err := newScorer(t, slow.URL, "").Score(ctx2, state(t))
	if err == nil || !strings.Contains(err.Error(), "retry after 30s") || time.Since(start) > 900*time.Millisecond {
		t.Fatalf("529 past the deadline: %v after %s", err, time.Since(start))
	}
	h := http.Header{}
	h.Set("Retry-After", time.Unix(100, 0).UTC().Format(http.TimeFormat))
	if d := retryAfter(h, time.Unix(90, 0)); d != 10*time.Second {
		t.Errorf("Retry-After as a date: %s", d)
	}
}

func TestMalformedAnswers(t *testing.T) {
	var good map[string]any
	if err := json.Unmarshal(fixture(t, "bruteforce-answer.json"), &good); err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(a map[string]any)) []byte {
		var c map[string]any
		b, _ := json.Marshal(good)
		json.Unmarshal(b, &c)
		f(c["answers"].(map[string]any))
		b, _ = json.Marshal(c)
		return b
	}
	for name, body := range map[string][]byte{
		"missing question": mutate(func(a map[string]any) { delete(a, "urgency") }),
		"extra question":   mutate(func(a map[string]any) { a["ban_now"] = map[string]any{"type": "noul", "noul": 1} }),
		"unknown choice":   mutate(func(a map[string]any) { a["intent"].(map[string]any)["choice"] = "ban_everyone" }),
		"wrong type":       mutate(func(a map[string]any) { a["collateral"].(map[string]any)["type"] = "score" }),
		"bad sum": mutate(func(a map[string]any) {
			a["urgency"].(map[string]any)["probabilities"] = map[string]any{"0": 0.5, "3": 0.9}
		}),
		"score out of range": mutate(func(a map[string]any) { a["exploit_reached"].(map[string]any)["score"] = 7 }),
		"noul out of range":  mutate(func(a map[string]any) { a["collateral"].(map[string]any)["noul"] = 1.5 }),
		"not json":           []byte(`{"answers": [`),
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
		_, err := newScorer(t, srv.URL, "").Score(context.Background(), state(t))
		srv.Close()
		if !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: err %v, want ErrMalformed", name, err)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"detail":"invalid key"}`))
	}))
	defer srv.Close()
	if _, err := newScorer(t, srv.URL, "").Score(context.Background(), state(t)); err == nil || !strings.Contains(err.Error(), "HTTP 401: {\"detail\":\"invalid key\"}") {
		t.Errorf("401: %v", err)
	}
}

func TestConfig(t *testing.T) {
	var n yaml.Node
	yaml.Unmarshal([]byte("model: jev-latest\n"), &n)
	if err := (&Scorer{}).Provision(context.Background(), module.Deps{}, n.Content[0]); err == nil {
		t.Error("an alias model was accepted")
	}
	t.Setenv("WARDEN_TEST_JEV_NONE", "")
	yaml.Unmarshal([]byte("api_key_env: WARDEN_TEST_JEV_NONE\n"), &n)
	s := &Scorer{}
	if err := s.Provision(context.Background(), module.Deps{}, n.Content[0]); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.Idle(), "WARDEN_TEST_JEV_NONE") {
		t.Errorf("Idle %q", s.Idle())
	}
}
