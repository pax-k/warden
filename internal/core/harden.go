package core

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pax-k/warden/pkg/model"
)

// warden harden (F2) runs as root, outside the daemon, and tells it what it
// did over the ctl socket. The daemon only records it: an event and a
// counter. Nothing here can apply or undo a fix.

// Harden results.
const (
	HardenApplied    = "applied"
	HardenFailed     = "failed"
	HardenRolledBack = "rolled_back"
)

const hardenTag = "warden.harden"

var hardenBackupRE = regexp.MustCompile(`^[0-9TZ]{16}$`)

type hardenRecord struct {
	Result string `json:"result"`
	Backup string `json:"backup"`
	Title  string `json:"title"`
}

// SubmitHarden records one apply, failure or rollback. It counts it in
// warden_harden_total{result} even when the event queue is full.
func (e *Engine) SubmitHarden(result, backup, title string) error {
	if !slices.Contains([]string{HardenApplied, HardenFailed, HardenRolledBack}, result) {
		return fmt.Errorf("%w: result must be applied, failed or rolled_back", ErrInvalid)
	}
	if backup != "" && !hardenBackupRE.MatchString(backup) {
		return fmt.Errorf("%w: backup is a time like 20261119T120000Z", ErrInvalid)
	}
	title = strings.Join(strings.Fields(title), " ")
	if title == "" || len(title) > 500 {
		return fmt.Errorf("%w: title is required (max 500 characters)", ErrInvalid)
	}
	e.Metrics.Inc(fmt.Sprintf(`warden_harden_total{result=%q}`, result))
	b, _ := json.Marshal(hardenRecord{Result: result, Backup: backup, Title: title})
	if !e.inject.send(model.RawRecord{Tag: hardenTag, Line: string(b)}) {
		return fmt.Errorf("%w: event queue is full or the pipeline is not running", ErrUnavailable)
	}
	return nil
}

func hardenEvent(r model.RawRecord, now time.Time) (model.Event, bool) {
	var in hardenRecord
	if json.Unmarshal([]byte(r.Line), &in) != nil || in.Result == "" {
		return model.Event{}, false
	}
	return model.Event{ID: model.NewID(now), Time: now, Source: "harden", Kind: model.KindHarden, Raw: r.Line,
		Fields: map[string]string{model.FieldResult: in.Result, model.FieldBackup: in.Backup, model.FieldTitle: in.Title}}, true
}
