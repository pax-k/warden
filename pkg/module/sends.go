package module

import (
	"fmt"
	"sync"
)

// Sends labels what a module sends off the host (ADR 0011). Every built-in
// module declares one; a test fails for a module without it.
type Sends string

const (
	// SendsNothing: no outbound traffic.
	SendsNothing Sends = "nothing"
	// SendsOwn: only the host's own requests (feed, GeoIP and CVE downloads).
	SendsOwn Sends = "own"
	// SendsAttacker: attacker addresses or attacker-supplied text (log
	// lines, user agents, paths).
	SendsAttacker Sends = "attacker"
	// SendsHost: facts about this host (evidence, audit findings, config).
	SendsHost Sends = "host"
)

// Outbound is a module's sends label and where the data goes.
type Outbound struct {
	Sends Sends  `json:"sends"`
	To    string `json:"to,omitempty"` // "" for SendsNothing
}

var (
	sendsMu sync.RWMutex
	sends   = map[string]Outbound{}
)

// DeclareSends records what the module id sends and to where. Call it from
// init() next to Register. Panics on a duplicate or an unknown label.
func DeclareSends(id string, s Sends, to string) {
	switch s {
	case SendsNothing, SendsOwn, SendsAttacker, SendsHost:
	default:
		panic(fmt.Sprintf("module: %s declares unknown sends label %q", id, s))
	}
	if s != SendsNothing && to == "" {
		panic("module: " + id + " sends data but names no destination")
	}
	sendsMu.Lock()
	defer sendsMu.Unlock()
	if _, dup := sends[id]; dup {
		panic("module: duplicate sends label for " + id)
	}
	sends[id] = Outbound{Sends: s, To: to}
}

// SendsOf returns the module's declared label.
func SendsOf(id string) (Outbound, bool) {
	sendsMu.RLock()
	defer sendsMu.RUnlock()
	o, ok := sends[id]
	return o, ok
}

// Idler is implemented by modules that can be enabled but have nothing to
// work with yet, such as an analyst without an API key. Idle returns why,
// or "" when the module is ready. The engine skips an idle module and shows
// the reason in health as information, not as a warning.
type Idler interface {
	Idle() string
}
