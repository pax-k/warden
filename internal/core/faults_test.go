package core

import (
	"strings"
	"testing"
	"time"

	"github.com/pax-k/warden/pkg/model"

	_ "github.com/pax-k/warden/modules/parser/fault"
)

func TestFaultHealth(t *testing.T) {
	f := &faultLog{}
	t0 := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	ev := func(at time.Time, comm string, planned bool) *model.Event {
		e := &model.Event{Time: at, Kind: model.KindServiceFault, Fields: map[string]string{model.FieldComm: comm}}
		if planned {
			e.Fields[model.FieldPlanned] = "true"
		}
		return e
	}
	if it := f.health(t0); it.Status != HealthOK || !strings.Contains(it.Reason, "no service faults") {
		t.Fatalf("empty: %+v", it)
	}
	f.note(ev(t0, "java", false))
	for i := range 6 {
		f.note(ev(t0.Add(time.Duration(i)*time.Minute), "nginx", true)) // restarts by the operator
	}
	if it := f.health(t0.Add(10 * time.Minute)); it.Status != HealthOK || it.Reason != "1 service faults in the last 24h: java 1" {
		t.Fatalf("one fault: %+v", it)
	}
	for i := range 5 {
		f.note(ev(t0.Add(time.Hour+time.Duration(i)*time.Minute), "nginx", false))
	}
	it := f.health(t0.Add(time.Hour + 10*time.Minute))
	if it.Status != HealthWarn || !strings.HasPrefix(it.Reason, "nginx crashed 5+ times") || !strings.Contains(it.Reason, "nginx 5, java 1") {
		t.Fatalf("crash loop: %+v", it)
	}
	if it := f.health(t0.Add(3 * time.Hour)); it.Status != HealthOK {
		t.Fatalf("an hour after the loop: %+v", it)
	}
	if it := f.health(t0.Add(30 * time.Hour)); !strings.Contains(it.Reason, "no service faults") {
		t.Fatalf("a day later: %+v", it)
	}
}

// The item is there only when a configured parser makes faults.
func TestFaultHealthRegistered(t *testing.T) {
	e, _, _ := newTestEngine(t, cfgYAML)
	for _, it := range e.Health().Items {
		if it.Component == "faults" {
			t.Fatal("faults item without parser.fault")
		}
	}
	e2, _, _ := newTestEngine(t, strings.Replace(cfgYAML, "parsers: [{module: parser.sshd}]", "parsers: [{module: parser.sshd}, {module: parser.fault}]", 1))
	found := false
	for _, it := range e2.Health().Items {
		found = found || it.Component == "faults"
	}
	if !found {
		t.Fatal("no faults item with parser.fault")
	}
}
