package core

import (
	"slices"
	"strings"
	"sync"
)

// maxUnrouted bounds the tags kept for the parsers health item.
const maxUnrouted = 16

// unroutedTags remembers the tags of records that no parser accepts: a
// source's tag, or a journald containers rule's (R7), that names a parser
// that isn't configured. Its lines are only counted as unparsed, so the
// parsers health item names the tags.
type unroutedTags struct {
	mu   sync.Mutex
	tags []string
}

// note records a tag and reports whether it is new.
func (u *unroutedTags) note(tag string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if slices.Contains(u.tags, tag) || len(u.tags) >= maxUnrouted {
		return false
	}
	u.tags = append(u.tags, tag)
	return true
}

func (u *unroutedTags) health() HealthItem {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.tags) == 0 {
		return HealthItem{Component: "parsers", Status: HealthOK}
	}
	return HealthItem{Component: "parsers", Status: HealthWarn,
		Reason: "records tagged " + strings.Join(u.tags, ", ") + " reach no parser: configure a parser that takes the tag (warden_records_unparsed_total counts them)"}
}
