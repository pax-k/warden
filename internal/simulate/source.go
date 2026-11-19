package simulate

import (
	"context"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// EventSource is what a simulation reads: stored events in time order.
// It lives outside simulate.go because tygo generates the dashboard types
// from that file, and an interface is never sent to the dashboard.
type EventSource interface {
	ScanEvents(ctx context.Context, q module.EventQuery, fn func(model.Event) bool) error
}
