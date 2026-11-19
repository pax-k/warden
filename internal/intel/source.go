package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/pax-k/warden/pkg/module"
)

// Source is one dataset that `warden intel update` keeps current: an IP
// reputation list, a CDN range file, a CVE catalogue. Each source owns where
// its data lives and must replace it atomically, keeping the previous copy
// when a download fails or looks wrong.
type Source interface {
	Name() string
	Licence() string
	Refresh() time.Duration
	// LastUpdate reports when the local copy was last replaced; ok is false
	// when there is none.
	LastUpdate() (t time.Time, ok bool)
	// Update downloads, checks and stores the data.
	Update(ctx context.Context, client *http.Client, now time.Time) (Result, error)
}

// Result summarises one successful update.
type Result struct {
	Count int    // entries stored
	Unit  string // what Count counts, e.g. "prefixes"
}

// Provider is implemented by modules whose data comes from `warden intel
// update` (enricher.iplist, and later others). The command instantiates every
// configured module, asks each provider for its sources and updates them, so
// a new dataset is one module, not a change to the command.
type Provider interface {
	IntelSources(cfg module.Config) ([]Source, error)
}

// UpdateResult is what UpdateSources did for one source.
type UpdateResult struct {
	Name    string
	Skipped string // why nothing was downloaded
	Result
	Err error
}

// UpdateSources updates every source that is due (or all with force). Errors
// are per source; one failure never stops the others.
func UpdateSources(ctx context.Context, client *http.Client, srcs []Source, now time.Time, force bool) []UpdateResult {
	if client == nil {
		client = HTTPClient(5 * time.Minute)
	}
	out := make([]UpdateResult, 0, len(srcs))
	seen := map[string]bool{}
	for _, s := range srcs {
		res := UpdateResult{Name: s.Name()}
		if seen[s.Name()] {
			res.Err = fmt.Errorf("%s: two sources share this name; skipped", s.Name())
			out = append(out, res)
			continue
		}
		seen[s.Name()] = true
		if last, ok := s.LastUpdate(); ok && !force && now.Sub(last) < s.Refresh()-dueSlack(s.Refresh()) {
			res.Skipped = "fresh until " + last.Add(s.Refresh()-dueSlack(s.Refresh())).Format(time.RFC3339)
			out = append(out, res)
			continue
		}
		res.Result, res.Err = s.Update(ctx, client, now)
		out = append(out, res)
	}
	return out
}

// dueSlack is how early a source counts as due. The timer starts runs a
// little more or less than an hour apart (and a download takes time), so
// without it a list refreshed every hour would skip every other run.
func dueSlack(refresh time.Duration) time.Duration {
	return min(refresh/10, 5*time.Minute)
}

// ShrinkAllower is a Source whose shrink guard `warden intel update
// --allow-shrink` lifts for one run: the operator checked that the source
// really shrank.
type ShrinkAllower interface {
	AllowShrink() Source
}

// ListSource is an IP list stored as <dir>/<name>.txt plus metadata.
type ListSource struct {
	List
	Dir string
	// AllowShrink accepts a download the shrink guard (List.MinRatio)
	// would refuse: the operator checked that the source really shrank.
	AllowShrink bool
}

// ListSources wraps lists stored in dir.
func ListSources(dir string, lists []List) []Source {
	out := make([]Source, 0, len(lists))
	for _, l := range lists {
		out = append(out, ListSource{List: l.Defaults(), Dir: dir})
	}
	return out
}

func (s ListSource) Name() string           { return s.List.Name }
func (s ListSource) Licence() string        { return s.List.Licence }
func (s ListSource) Refresh() time.Duration { return s.List.Refresh }

func (s ListSource) LastUpdate() (time.Time, bool) {
	m, ok := ReadMeta(s.Dir, s.List.Name)
	return m.Updated, ok
}

func (s ListSource) Update(ctx context.Context, client *http.Client, now time.Time) (Result, error) {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return Result{}, err
	}
	prev, had := ReadMeta(s.Dir, s.List.Name)
	n, err := updateOne(ctx, client, s.Dir, s.List, prev, had, s.AllowShrink, now)
	return Result{Count: n, Unit: "prefixes"}, err
}

// Download fetches url (http(s) or file://) with the same checks as IP lists:
// a User-Agent, a 200 status and a size cap. It is for sources other than IP
// lists.
func Download(ctx context.Context, client *http.Client, name, url string, maxBytes int64) ([]byte, error) {
	if client == nil {
		client = HTTPClient(5 * time.Minute)
	}
	return fetch(ctx, client, List{Name: name, URL: url, MaxBytes: maxBytes})
}

// WriteAtomic replaces name with b in one rename, so readers see the old or
// the new file, never a partial one.
func WriteAtomic(name string, b []byte) error { return writeAtomic(name, b) }

// WriteMeta stores a source's metadata next to its data, in the format
// ReadMeta reads.
func WriteMeta(dir string, m Meta) error {
	_, mp := Paths(dir, m.Name)
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeAtomic(mp, b)
}
