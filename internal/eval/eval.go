package eval

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/pax-k/warden/internal/config"
	"github.com/pax-k/warden/internal/core"
	"github.com/pax-k/warden/internal/replay"
	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
)

// Corpus is the labelled corpus file (testdata/eval/corpus.yaml).
type Corpus struct {
	Cases  []Case  `yaml:"cases"`
	Labels []Label `yaml:"labels"`
}

// Case is one replay: its inputs ("path:tag") and the clock it starts at.
type Case struct {
	Name   string    `yaml:"name"`
	Now    time.Time `yaml:"now"`
	Inputs []string  `yaml:"inputs"`
}

// Label says what the incidents matching Key (a glob over incident keys)
// really were.
type Label struct {
	Key   string `yaml:"key"`
	Label string `yaml:"label"` // malicious | benign
	Why   string `yaml:"why"`
}

// LoadCorpus reads a corpus file; input paths are relative to root.
func LoadCorpus(file, root string) (*Corpus, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c Corpus
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for i := range c.Cases {
		for j, in := range c.Cases[i].Inputs {
			p := replay.ParseInput(in)
			if !filepath.IsAbs(p.Path) {
				p.Path = filepath.Join(root, p.Path)
			}
			c.Cases[i].Inputs[j] = p.Path + ":" + p.Tag
		}
	}
	for _, l := range c.Labels {
		if l.Label != "malicious" && l.Label != "benign" {
			return nil, fmt.Errorf("%s: label %q for %s: use malicious or benign", file, l.Label, l.Key)
		}
		if _, err := path.Match(l.Key, ""); err != nil {
			return nil, fmt.Errorf("%s: key %q: %w", file, l.Key, err)
		}
	}
	return &c, nil
}

// Options choose the candidates. Every model call is opt-in.
type Options struct {
	Jev     bool // score with the configured scorer (scorer.jev)
	Analyst bool // assess with the configured analyst
	Log     *slog.Logger
}

// Replay replays the corpus into a new store at db with the chosen models
// on (shadow scorer, analyst at every severity), then writes the corpus
// labels onto the matching incidents. It returns how many incidents were
// labelled.
func Replay(ctx context.Context, base *config.Config, c *Corpus, db string, o Options) (int, error) {
	tmp, err := os.MkdirTemp("", "warden-eval-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(tmp)
	labelled := func(key string) bool {
		for _, l := range c.Labels {
			if ok, _ := path.Match(l.Key, key); ok {
				return true
			}
		}
		return false
	}
	judged := map[string]bool{} // incidents of earlier cases in the same store
	for _, cs := range c.Cases {
		cfg := *base
		cfg.Scorer.Enabled = o.Jev && base.Scorer.Module != ""
		cfg.Analyst.Enabled = o.Analyst && base.Analyst.Module != ""
		// Nothing is queued while the replay runs, where a judgement would
		// see the incident half-built and its state would depend on timing.
		// Each labelled incident is judged once, after the replay.
		cfg.Scorer.MinSeverity, cfg.Analyst.MinSeverity = model.Severity(1<<30), model.Severity(1<<30)
		var inputs []replay.Input
		for _, s := range cs.Inputs {
			in := replay.ParseInput(s)
			if strings.HasSuffix(in.Path, ".gz") {
				if in.Path, err = gunzip(in.Path, tmp); err != nil {
					return 0, err
				}
			}
			inputs = append(inputs, in)
		}
		judge := func(ctx context.Context, e *core.Engine) error {
			incs, err := e.Store().ListIncidents(ctx, "", time.Time{}, 100000)
			if err != nil {
				return err
			}
			sort.Slice(incs, func(i, j int) bool { return incs[i].ID < incs[j].ID })
			for _, inc := range incs {
				if judged[inc.ID] {
					continue
				}
				judged[inc.ID] = true
				if !labelled(inc.Key) {
					continue
				}
				e.ScoreNow(ctx, inc.ID)
				e.AssessNow(ctx, inc.ID)
			}
			return nil
		}
		if _, err := replay.Run(ctx, &cfg, inputs, replay.Options{Log: o.Log, Now: cs.Now, DB: db, WithAnalyst: cfg.Analyst.Enabled, After: judge}); err != nil {
			return 0, fmt.Errorf("case %s: %w", cs.Name, err)
		}
	}
	st, err := store.Open(db, store.Options{})
	if err != nil {
		return 0, err
	}
	defer st.Close()
	incs, err := st.ListIncidents(ctx, "", time.Time{}, 100000)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, inc := range incs {
		for _, l := range c.Labels {
			if ok, _ := path.Match(l.Key, inc.Key); !ok {
				continue
			}
			if _, err := st.SaveLabel(ctx, store.DecisionLabel{IncidentID: inc.ID, Label: l.Label, Actor: "eval:corpus", Note: l.Why, Time: inc.Opened}); err != nil {
				return n, err
			}
			n++
			break
		}
	}
	return n, nil
}

func gunzip(src, dir string) (string, error) {
	f, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", src, err)
	}
	dst := filepath.Join(dir, strings.TrimSuffix(filepath.Base(src), ".gz"))
	out, err := os.Create(dst)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, io.LimitReader(zr, 1<<30)); err != nil {
		out.Close()
		return "", err
	}
	return dst, out.Close()
}

// Candidate is one model's results.
type Candidate struct {
	By           string  `json:"by"`
	ModelVersion string  `json:"model_version"`
	Metrics      Metrics `json:"metrics"`
	samples      []Sample
}

// Report is what `warden eval` prints.
type Report struct {
	Labelled   int         `json:"labelled_incidents"`
	Malicious  int         `json:"malicious"`
	Benign     int         `json:"benign"`
	Candidates []Candidate `json:"candidates"`
	Forecaster *Forecast   `json:"forecaster,omitempty"`
}

// Measure joins the decision log with the incident labels in a store: each
// model's latest judgement of each labelled incident becomes a sample.
func Measure(ctx context.Context, st *store.Store) (*Report, error) {
	labels, err := incidentLabels(ctx, st)
	if err != nil {
		return nil, err
	}
	rep := &Report{Labelled: len(labels)}
	for _, l := range labels {
		if l {
			rep.Malicious++
		} else {
			rep.Benign++
		}
	}
	type key struct{ by, version string }
	cands := map[key]*Candidate{}
	errs := map[string]int{}  // by model; failed calls carry no version
	seen := map[string]bool{} // by|incident: the newest row only
	for id, mal := range labels {
		rows, err := st.FindDecisions(ctx, store.DecisionFilter{IncidentID: id, Limit: 1000})
		if err != nil {
			return nil, err
		}
		for _, d := range rows { // newest first
			if seen[d.By+"|"+id] {
				continue
			}
			seen[d.By+"|"+id] = true // the newest row is the judgement, failed or not
			k := key{d.By, d.ModelVersion}
			if d.Error != "" {
				errs[d.By]++
				continue
			}
			c := cands[k]
			if c == nil {
				c = &Candidate{By: d.By, ModelVersion: d.ModelVersion}
				cands[k] = c
			}
			c.samples = append(c.samples, Sample{P: maliciousP(d), Malicious: mal, LatencyMS: d.LatencyMS, TokensIn: d.TokensIn, TokensOut: d.TokensOut})
		}
	}
	// Each model's errors go to its version with the most samples; a model
	// whose every call failed still shows.
	errAt := map[key]int{}
	for by, n := range errs {
		var best *key
		for k, c := range cands {
			if k.by == by && (best == nil || len(c.samples) > len(cands[*best].samples)) {
				kk := k
				best = &kk
			}
		}
		if best == nil {
			k := key{by, ""}
			cands[k] = &Candidate{By: by}
			best = &k
		}
		errAt[*best] = n
	}
	for k, c := range cands {
		var price *Price
		if p, ok := Prices[c.ModelVersion]; ok {
			price = &p
		} else if p, ok := Prices[strings.TrimSuffix(c.ModelVersion, "-"+lastDash(c.ModelVersion))]; ok {
			price = &p // a dated snapshot of a priced model
		}
		c.Metrics = Compute(c.samples, price, errAt[k])
		rep.Candidates = append(rep.Candidates, *c)
	}
	sort.Slice(rep.Candidates, func(i, j int) bool {
		return rep.Candidates[i].By+rep.Candidates[i].ModelVersion < rep.Candidates[j].By+rep.Candidates[j].ModelVersion
	})
	return rep, nil
}

func lastDash(s string) string {
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		return s[i+1:]
	}
	return ""
}

// incidentLabels is each labelled incident's latest label: true for
// malicious.
func incidentLabels(ctx context.Context, st *store.Store) (map[string]bool, error) {
	incs, err := st.ListIncidents(ctx, "", time.Time{}, 100000)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, inc := range incs {
		ls, err := st.FindLabels(ctx, store.LabelFilter{IncidentID: inc.ID, Limit: 1000})
		if err != nil {
			return nil, err
		}
		for _, l := range ls { // newest first
			if l.DecisionID != "" || (l.Label != "malicious" && l.Label != "benign") {
				continue
			}
			out[inc.ID] = l.Label == "malicious"
			break
		}
	}
	return out, nil
}

// hostileIntents are the scorer's intent options that mean an attack.
var hostileIntents = []string{"credential_attack", "exploit_attempt", "recon_scan"}

// maliciousP is a judgement's probability that the incident is an attack;
// above 0.5 counts as calling it malicious.
// A scorer row uses its intent distribution: the hostile intents' mass plus
// half of not_enough_evidence. An analyst row has a verdict and a
// confidence: malicious → confidence, benign → 1 - confidence, suspicious
// and unknown → 0.5.
func maliciousP(d store.DecisionRecord) float64 {
	for _, a := range d.Answers {
		if a.Question == "intent" && len(a.Probabilities) > 0 {
			p := 0.5 * a.Probabilities["not_enough_evidence"]
			for _, h := range hostileIntents {
				p += a.Probabilities[h]
			}
			return clamp(p)
		}
	}
	switch d.Verdict {
	case "malicious":
		return clamp(d.Confidence)
	case "benign":
		return clamp(1 - d.Confidence)
	default:
		return 0.5
	}
}

func clamp(p float64) float64 {
	if p < 0 {
		return 0
	}
	if p > 1 {
		return 1
	}
	return p
}
