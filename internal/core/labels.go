package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/pax-k/warden/internal/store"
)

// Operator labels (P0d). benign and malicious say what an incident really
// was; confirm and reject say whether an assessment or an action was right.
const (
	LabelBenign    = "benign"
	LabelMalicious = "malicious"
	LabelConfirm   = "confirm"
	LabelReject    = "reject"
)

const maxLabelNote = 500

type actorKey struct{}

// WithActor records who is making the request: "web" for the dashboard,
// "ctl:<user>" for the control socket. Set by the server that accepted the
// request, never from anything the caller sent.
func WithActor(ctx context.Context, actor string) context.Context {
	return context.WithValue(ctx, actorKey{}, actor)
}

// Actor returns who is making the request, or "operator" when no server
// said.
func Actor(ctx context.Context) string {
	if a, _ := ctx.Value(actorKey{}).(string); a != "" {
		return a
	}
	return "operator"
}

// Label stores an operator label on an incident, an assessment (a
// decision-log row) or an action, found by id. The actor comes from ctx and
// the time from the engine's clock.
func (e *Engine) Label(ctx context.Context, id, label, note string) (store.DecisionLabel, error) {
	l := store.DecisionLabel{Label: strings.ToLower(strings.TrimSpace(label)), Actor: Actor(ctx), Note: cleanNote(note), Time: e.clock.Now().UTC()}
	id = strings.TrimSpace(id)
	if id == "" {
		return l, fmt.Errorf("%w: name an incident, an assessment or an action", ErrInvalid)
	}
	kind, err := e.labelTarget(ctx, id)
	if err != nil {
		return l, err
	}
	switch l.Label {
	case LabelBenign, LabelMalicious:
		if kind != "incident" {
			return l, fmt.Errorf("%w: %s describes an incident, and %s is an %s; label it confirm or reject", ErrInvalid, l.Label, id, kind)
		}
	case LabelConfirm, LabelReject:
		if kind == "incident" {
			return l, fmt.Errorf("%w: %s describes an assessment or an action; label an incident benign or malicious", ErrInvalid, l.Label)
		}
	default:
		return l, fmt.Errorf("%w: label must be benign, malicious, confirm or reject", ErrInvalid)
	}
	switch kind {
	case "incident":
		l.IncidentID = id
	case "assessment":
		l.DecisionID = id
	default:
		l.ActionID = id
	}
	l.ID, err = e.store.SaveLabel(ctx, l)
	return l, err
}

// labelTarget says what id names: "incident", "assessment" or "action".
func (e *Engine) labelTarget(ctx context.Context, id string) (string, error) {
	if _, err := e.store.GetIncident(ctx, id); err == nil {
		return "incident", nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	ds, err := e.store.FindDecisions(ctx, store.DecisionFilter{ID: id, Limit: 1})
	if err != nil {
		return "", err
	}
	if len(ds) > 0 {
		return "assessment", nil
	}
	if _, _, err := e.store.GetAction(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: no incident, assessment or action %q", store.ErrNotFound, id)
		}
		return "", err
	}
	return "action", nil
}

// cleanNote trims a note to one line of at most maxLabelNote characters.
func cleanNote(s string) string {
	s = oneLine(s)
	if r := []rune(s); len(r) > maxLabelNote {
		s = string(r[:maxLabelNote])
	}
	return s
}

// oneLine trims operator-typed text and turns control characters into
// spaces and drops format characters (bidi overrides, zero-width), so it
// prints as one line that reads as written.
func oneLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r):
			return ' '
		case unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s))
}
