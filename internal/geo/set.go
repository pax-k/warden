package geo

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// closeGrace is how long a replaced database stays open, so lookups that
// started before a reload can finish.
var closeGrace = 30 * time.Second

type loaded struct {
	path string
	db   *DB
	mod  time.Time
	size int64
}

// Set combines several databases (typically a country one and an ASN one)
// into one lookup, and can reload them when the files change. It is safe for
// concurrent use.
type Set struct {
	paths []string
	mu    sync.Mutex // serializes Reload and Close
	cur   atomic.Pointer[[]loaded]
	key   string // set for a Shared set
}

// shared holds one Set per list of files, so the enricher and the dashboard
// keep a single copy of each database in memory.
var shared struct {
	mu   sync.Mutex
	sets map[string]*Set
	refs map[string]int
}

// Shared returns the process's Set for these files, opening it on first
// use. Each caller's Close releases its reference; the databases close with
// the last one. The error is from the first open only.
func Shared(paths ...string) (*Set, error) {
	key := strings.Join(paths, "\x00")
	shared.mu.Lock()
	defer shared.mu.Unlock()
	if s, ok := shared.sets[key]; ok {
		shared.refs[key]++
		return s, nil
	}
	s, err := OpenSet(paths...)
	s.key = key
	if shared.sets == nil {
		shared.sets, shared.refs = map[string]*Set{}, map[string]int{}
	}
	shared.sets[key], shared.refs[key] = s, 1
	return s, err
}

// OpenSet opens the given files. Missing files are skipped (Loaded reports how
// many were opened) so a daemon can start before the first download; Reload
// picks them up later. Other errors are returned.
func OpenSet(paths ...string) (*Set, error) {
	s := &Set{paths: paths}
	empty := []loaded{}
	s.cur.Store(&empty)
	_, err := s.Reload()
	return s, err
}

// Reload reopens any file that appeared or changed since the last load and
// reports whether anything changed. On error the previous databases stay.
func (s *Set) Reload() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := *s.cur.Load()
	byPath := map[string]loaded{}
	for _, l := range old {
		byPath[l.path] = l
	}
	var next []loaded
	var replaced []*DB
	var errs []error
	changed := false
	for _, p := range s.paths {
		st, err := os.Stat(p)
		prev, had := byPath[p]
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			if had { // file vanished: keep serving the old copy
				next = append(next, prev)
			}
			continue
		}
		if had && prev.mod.Equal(st.ModTime()) && prev.size == st.Size() {
			next = append(next, prev)
			continue
		}
		db, err := OpenInMemory(p)
		if err != nil {
			errs = append(errs, err)
			if had {
				next = append(next, prev)
			}
			continue
		}
		next = append(next, loaded{path: p, db: db, mod: st.ModTime(), size: st.Size()})
		if had {
			replaced = append(replaced, prev.db)
		}
		changed = true
	}
	s.cur.Store(&next)
	if len(replaced) > 0 {
		time.AfterFunc(closeGrace, func() {
			for _, db := range replaced {
				_ = db.Close()
			}
		})
	}
	return changed, errors.Join(errs...)
}

// Lookup merges what every database knows about addr; earlier files win for
// fields more than one database provides.
func (s *Set) Lookup(addr netip.Addr) (Info, bool) {
	var out Info
	found := false
	for _, l := range *s.cur.Load() {
		info, ok := l.db.Lookup(addr)
		if !ok {
			continue
		}
		found = true
		if out.Country == "" {
			out.Country, out.CountryName = info.Country, info.CountryName
		}
		if out.City == "" {
			out.City = info.City
		}
		if out.Lat == nil && info.Lat != nil {
			out.Lat, out.Lon = info.Lat, info.Lon
		}
		if out.ASN == 0 {
			out.ASN, out.Org = info.ASN, info.Org
		}
	}
	return out, found
}

// Type lists the loaded databases' types, e.g. "DBIP-Country-Lite+DBIP-ASN-Lite".
func (s *Set) Type() string {
	var ts []string
	for _, l := range *s.cur.Load() {
		ts = append(ts, l.db.Type())
	}
	return strings.Join(ts, "+")
}

// Loaded is the number of open databases.
func (s *Set) Loaded() int { return len(*s.cur.Load()) }

// Close closes all databases. For a Shared set it releases one reference.
func (s *Set) Close() error {
	if s.key != "" {
		shared.mu.Lock()
		shared.refs[s.key]--
		last := shared.refs[s.key] <= 0
		if last {
			delete(shared.sets, s.key)
			delete(shared.refs, s.key)
		}
		shared.mu.Unlock()
		if !last {
			return nil
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var errs []error
	for _, l := range *s.cur.Load() {
		errs = append(errs, l.db.Close())
	}
	empty := []loaded{}
	s.cur.Store(&empty)
	return errors.Join(errs...)
}

func (s *Set) String() string { return fmt.Sprintf("geo.Set(%d/%d loaded)", s.Loaded(), len(s.paths)) }
