package core

import (
	"context"
	"errors"
	"testing"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

func TestSubmitHarden(t *testing.T) {
	ctx := context.Background()
	e, st, _ := newTestEngine(t, cfgYAML)
	for _, bad := range []struct{ result, backup, title string }{
		{"done", "", "x"},
		{HardenApplied, "../../etc", "x"},
		{HardenApplied, "20261119T120000Z", " "},
	} {
		if err := e.SubmitHarden(bad.result, bad.backup, bad.title); !errors.Is(err, ErrInvalid) {
			t.Errorf("%v: %v", bad, err)
		}
	}
	// The pipeline isn't running here: counted anyway, and reported.
	if err := e.SubmitHarden(HardenRolledBack, "20261119T120000Z", "confirm window expired"); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	if e.Metrics.Get(`warden_harden_total{result="rolled_back"}`) != 1 {
		t.Fatal("not counted")
	}
	// What the injector would deliver becomes a host.harden event.
	e.process(ctx, model.RawRecord{Tag: hardenTag, Line: `{"result":"applied","backup":"20261119T120000Z","title":"2 fixes"}`})
	st.Flush()
	evs, err := st.QueryEvents(ctx, module.EventQuery{Kind: model.KindHarden, Limit: 5})
	if err != nil || len(evs) != 1 || evs[0].Fields[model.FieldResult] != HardenApplied || evs[0].Fields[model.FieldBackup] != "20261119T120000Z" {
		t.Fatalf("%v %+v", err, evs)
	}
}
