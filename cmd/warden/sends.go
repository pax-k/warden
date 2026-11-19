package main

import (
	"fmt"
	"strings"

	"github.com/pax-k/warden/pkg/module"
)

// sendsTable is the "What leaves the host" table in docs/install.md, made
// from the modules' sends labels (ADR 0011). TestSendsTableInInstallDoc
// keeps the doc in step.
func sendsTable() string {
	var b strings.Builder
	b.WriteString("| Module | Sends | To |\n|---|---|---|\n")
	for _, id := range module.IDs() {
		o, ok := module.SendsOf(id)
		if !ok || o.Sends == module.SendsNothing {
			continue
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", id, o.Sends, o.To)
	}
	return b.String()
}
