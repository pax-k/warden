package core

import (
	"context"
	"fmt"
	"testing"

	"github.com/pax-k/warden/internal/store"
	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// A container's lines (source.journald containers, R7) give events the
// container field and the incident its container list.
func TestContainerOnEventsAndIncidents(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	for i := range 4 {
		c := "shop-web"
		if i == 3 {
			c = "shop-admin"
		}
		e.process(ctx, model.RawRecord{Tag: "sshd", Source: "containers",
			Line: fmt.Sprintf("Nov 18 10:00:0%d h sshd[1]: Failed password for root from 198.51.100.40 port 1 ssh2", i),
			Meta: map[string]string{model.FieldContainer: c, model.FieldImage: "linuxserver/openssh-server", "container_id": "a1b2"}})
	}
	st.Flush()
	evs, err := st.QueryEvents(ctx, module.EventQuery{Container: "shop-web"})
	if err != nil || len(evs) != 3 || evs[0].Fields[model.FieldImage] != "linuxserver/openssh-server" {
		t.Fatalf("events %v %+v", err, evs)
	}
	e.flushDirty(ctx)
	incs, err := st.FindIncidents(ctx, store.IncidentFilter{Container: "shop-web"})
	if err != nil || len(incs) != 1 {
		t.Fatalf("incidents %v %+v", err, incs)
	}
	// The signal fired on the third line; the fourth, after it, adds none.
	if got := incs[0].Containers; len(got) != 1 || got[0] != "shop-web" {
		t.Fatalf("containers %v", got)
	}
}

func TestAddContainerCap(t *testing.T) {
	inc := &model.Incident{}
	for i := range model.MaxIncidentContainers + 3 {
		ev := &model.Event{Fields: map[string]string{model.FieldContainer: fmt.Sprintf("c%d", i%(model.MaxIncidentContainers+2))}}
		addContainer(inc, ev)
		addContainer(inc, ev) // twice: kept once
	}
	addContainer(inc, nil)
	addContainer(inc, &model.Event{})
	if len(inc.Containers) != model.MaxIncidentContainers || inc.Containers[0] != "c0" {
		t.Fatalf("containers %v", inc.Containers)
	}
}

// A tag no parser takes (a containers rule naming a missing parser) turns
// the parsers health item to warn, naming the tag.
func TestUnroutedTagHealth(t *testing.T) {
	ctx := context.Background()
	e, _, _ := newTestEngine(t, cfgYAML)
	if h := healthOf(e, "parsers"); h.Status != HealthOK {
		t.Fatalf("health %+v", h)
	}
	e.process(ctx, model.RawRecord{Tag: "sshd", Line: "Nov 18 10:00:00 h sshd[1]: nothing to see"}) // routed, just unparsed
	if h := healthOf(e, "parsers"); h.Status != HealthOK {
		t.Fatalf("a routed tag warned: %+v", h)
	}
	for range 3 {
		e.process(ctx, model.RawRecord{Tag: "caddy", Source: "containers", Line: `{"msg":"x"}`})
	}
	if h := healthOf(e, "parsers"); h.Status != HealthWarn || h.Reason[:19] != "records tagged cadd" {
		t.Fatalf("health %+v", h)
	}
}
