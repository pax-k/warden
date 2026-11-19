// Package jev is scorer.jev: TypeSafe's Jev answers warden's typed
// questions about an incident's scorer state (J1, shadow mode). One JSON
// POST to /v1/systemone; no SDK and no cgo. The state carries no address,
// user name, path or raw line (internal/evidence.Scorer builds it), and the
// answers never propose an action.
package jev

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/clock"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func init() {
	module.Register("scorer.jev", func() module.Module { return &Scorer{} })
	module.DeclareSends("scorer.jev", module.SendsHost, "api.typesafe.ai (the scorer state: incident behaviour and host facts, without addresses, names or raw lines)")
}

// DefaultModel is the pinned Jev version: never an alias, whose answers
// move without notice.
const DefaultModel = "jev-1.13.0"

const (
	defaultBaseURL = "https://api.typesafe.ai"
	maxRetries     = 2       // after a 429 or 529, within the call's deadline
	maxBody        = 1 << 20 // a response is a few KiB
)

type config struct {
	Model     string `yaml:"model"`
	APIKeyEnv string `yaml:"api_key_env"`
	BaseURL   string `yaml:"base_url"` // a test fake or a proxy
}

// Scorer is scorer.jev.
type Scorer struct {
	cfg   config
	name  string
	key   string
	http  *http.Client
	clock clock.Clock
}

func (s *Scorer) Provision(_ context.Context, d module.Deps, c module.Config) error {
	cfg := config{Model: DefaultModel, APIKeyEnv: "TYPESAFE_API_KEY", BaseURL: defaultBaseURL}
	if err := c.Decode(&cfg); err != nil {
		return err
	}
	if strings.HasSuffix(cfg.Model, "-latest") || strings.HasSuffix(cfg.Model, "-preview") {
		return fmt.Errorf("scorer.jev: model %q is an alias that moves without notice; pin a version such as %s", cfg.Model, DefaultModel)
	}
	s.cfg, s.name = cfg, d.Name
	s.key = os.Getenv(cfg.APIKeyEnv)
	s.http = &http.Client{} // the engine's context carries the deadline
	s.clock = d.Clock
	if s.clock == nil {
		s.clock = clock.Real{}
	}
	return nil
}

// Idle reports a missing key: the engine then sends nothing.
func (s *Scorer) Idle() string {
	if s.key == "" {
		return "no API key (" + s.cfg.APIKeyEnv + " is not set)"
	}
	return ""
}

type request struct {
	Model     string              `json:"model"`
	State     json.RawMessage     `json:"state"`
	Questions map[string]Question `json:"questions"`
}

type answer struct {
	Type          string             `json:"type"`
	Choice        string             `json:"choice"`
	Score         *float64           `json:"score"`
	Noul          *float64           `json:"noul"`
	Confidence    *float64           `json:"confidence"`
	Probabilities map[string]float64 `json:"probabilities"`
}

type response struct {
	Model   string            `json:"model"`
	Answers map[string]answer `json:"answers"`
	Usage   struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

// ErrMalformed marks an answer that does not fit the questions sent.
var ErrMalformed = errors.New("scorer.jev: malformed answer")

// Score sends the state with the v1 questions and validates the answers.
func (s *Scorer) Score(ctx context.Context, st module.ScorerState) (*model.Scores, error) {
	body, err := json.Marshal(request{Model: s.cfg.Model, State: st.State, Questions: Questions})
	if err != nil {
		return nil, err
	}
	raw, err := s.post(ctx, body)
	if err != nil {
		return nil, err
	}
	var r response
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	answers, err := validate(r.Answers)
	if err != nil {
		return nil, err
	}
	out := &model.Scores{
		By: "scorer:" + s.name, Time: s.clock.Now(), Model: s.cfg.Model, ModelVersion: r.Model,
		QuestionsVersion: QuestionsVersion, StateHash: st.Hash, Answers: answers, Shadow: true,
		TokensIn: r.Usage.InputTokens, TokensOut: r.Usage.OutputTokens,
	}
	if r.Model == "" {
		return nil, fmt.Errorf("%w: no model in the response", ErrMalformed)
	}
	out.Verdict, out.Confidence, out.Summary = combine(answers)
	return out, nil
}

// post sends the request, waiting out a 429 or 529 for as long as the
// server asks (Retry-After or retry-after-ms) when that fits in the
// context's deadline.
func (s *Scorer) post(ctx context.Context, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.cfg.BaseURL, "/")+"/v1/systemone", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+s.key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("scorer.jev: %w", err)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("scorer.jev: reading the answer: %w", err)
		}
		switch {
		case resp.StatusCode == http.StatusOK:
			if len(b) > maxBody {
				return nil, fmt.Errorf("%w: response over %d bytes", ErrMalformed, maxBody)
			}
			return b, nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == 529:
			wait := retryAfter(resp.Header, time.Now())
			dl, ok := ctx.Deadline()
			// The deadline is wall-clock time, also in replay.
			if attempt >= maxRetries || (ok && time.Now().Add(wait).After(dl)) {
				return nil, fmt.Errorf("scorer.jev: %s, retry after %s", http.StatusText(resp.StatusCode), wait.Round(time.Millisecond))
			}
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		default:
			return nil, fmt.Errorf("scorer.jev: HTTP %d: %s", resp.StatusCode, errDetail(b))
		}
	}
}

// retryAfter reads retry-after-ms, then Retry-After (seconds or a date);
// one second when neither is there.
func retryAfter(h http.Header, now time.Time) time.Duration {
	if ms, err := strconv.ParseFloat(h.Get("retry-after-ms"), 64); err == nil && ms >= 0 {
		return time.Duration(ms * float64(time.Millisecond))
	}
	v := h.Get("Retry-After")
	if secs, err := strconv.ParseFloat(v, 64); err == nil && secs >= 0 {
		return time.Duration(secs * float64(time.Second))
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return time.Second
}

// errDetail keeps an error body short and on one line; it is the server's
// text, logged and stored, never sent to a model.
func errDetail(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// validate checks every answer against the question it answers and turns
// them into model answers, sorted by question id.
func validate(got map[string]answer) ([]model.Answer, error) {
	bad := func(id, f string, a ...any) error {
		return fmt.Errorf("%w: %s: %s", ErrMalformed, id, fmt.Sprintf(f, a...))
	}
	for id := range got {
		if _, ok := Questions[id]; !ok {
			return nil, bad(id, "not a question that was asked")
		}
	}
	ids := make([]string, 0, len(Questions))
	for id := range Questions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []model.Answer
	for _, id := range ids {
		q := Questions[id]
		a, ok := got[id]
		if !ok {
			return nil, bad(id, "no answer")
		}
		if a.Type != q.Type {
			return nil, bad(id, "answered as %q, asked as %q", a.Type, q.Type)
		}
		if a.Confidence != nil && !unit(*a.Confidence) {
			return nil, bad(id, "confidence %v is outside 0-1", *a.Confidence)
		}
		ma := model.Answer{Question: id, Kind: q.Type, Confidence: a.Confidence}
		switch q.Type {
		case "choice":
			opts := q.Criteria.(map[string]string)
			if _, ok := opts[a.Choice]; !ok {
				return nil, bad(id, "choice %q is not an option", a.Choice)
			}
			if err := distribution(a.Probabilities, func(k string) bool { _, ok := opts[k]; return ok }); err != nil {
				return nil, bad(id, "%v", err)
			}
			ma.Answer, ma.Probability, ma.Probabilities = a.Choice, a.Probabilities[a.Choice], a.Probabilities
		case "score":
			n := len(q.Criteria.([]string))
			if a.Score == nil || *a.Score < 0 || *a.Score > float64(n-1) || math.IsNaN(*a.Score) {
				return nil, bad(id, "score missing or outside 0-%d", n-1)
			}
			if err := distribution(a.Probabilities, func(k string) bool { i, err := strconv.Atoi(k); return err == nil && i >= 0 && i < n }); err != nil {
				return nil, bad(id, "%v", err)
			}
			best := argmax(a.Probabilities)
			ma.Value, ma.Answer, ma.Probability, ma.Probabilities = *a.Score, best, a.Probabilities[best], a.Probabilities
		case "noul":
			if a.Noul == nil || !unit(*a.Noul) {
				return nil, bad(id, "noul missing or outside 0-1")
			}
			p := *a.Noul
			ma.Value, ma.Answer, ma.Probability = p, "no", 1-p
			if p >= 0.5 {
				ma.Answer, ma.Probability = "yes", p
			}
		}
		out = append(out, ma)
	}
	return out, nil
}

func unit(v float64) bool { return v >= 0 && v <= 1 && !math.IsNaN(v) }

// distribution checks probabilities: known keys, each 0-1, summing to
// about 1.
func distribution(p map[string]float64, known func(string) bool) error {
	if len(p) == 0 {
		return errors.New("no probabilities")
	}
	sum := 0.0
	for k, v := range p {
		if !known(k) {
			return fmt.Errorf("probability for unknown option %q", k)
		}
		if !unit(v) {
			return fmt.Errorf("probability %v for %q is outside 0-1", v, k)
		}
		sum += v
	}
	if math.Abs(sum-1) > 0.02 {
		return fmt.Errorf("probabilities sum to %.3f, not 1", sum)
	}
	return nil
}

func argmax(p map[string]float64) string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	best := keys[0]
	for _, k := range keys {
		if p[k] > p[best] {
			best = k
		}
	}
	return best
}

func find(as []model.Answer, id string) model.Answer {
	for _, a := range as {
		if a.Question == id {
			return a
		}
	}
	return model.Answer{}
}

// combine turns the answers into a verdict, a confidence and a summary in
// code. The summary is a template, labelled as such: no model wrote it.
func combine(as []model.Answer) (verdict string, conf float64, summary string) {
	intent := find(as, "intent")
	verdict = intentVerdict[intent.Answer]
	conf = intent.Probability
	if intent.Confidence != nil {
		conf = *intent.Confidence
	}
	parts := []string{fmt.Sprintf("Likely %s (%.2f).", intentText[intent.Answer], intent.Probability)}
	if m := find(as, "credential_misuse"); m.Value >= 0.5 {
		parts = append(parts, fmt.Sprintf("An account was probably used by someone else (%.2f).", m.Value))
	}
	if e := find(as, "exploit_reached"); e.Value >= 2 {
		parts = append(parts, fmt.Sprintf("Probing got answers (exploit level %.1f of 4).", e.Value))
	}
	if c := find(as, "collateral"); c.Value >= 0.5 {
		parts = append(parts, fmt.Sprintf("Blocking may hit legitimate users (%.2f).", c.Value))
	}
	urg := map[string]string{"0": "a digest", "1": "today", "2": "within the hour", "3": "now"}[find(as, "urgency").Answer]
	if urg != "" {
		parts = append(parts, "Look: "+urg+".")
	}
	return verdict, conf, strings.Join(parts, " ") + " (From Jev's scores; not written by a model.)"
}
