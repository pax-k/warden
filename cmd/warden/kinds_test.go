package main

import (
	"testing"

	"github.com/pax-k/warden/pkg/model"
	"github.com/pax-k/warden/pkg/module"
)

// Every kind a built-in module declares it emits is in the event schema.
func TestEmittedKindsDeclared(t *testing.T) {
	for _, id := range module.IDs() {
		m, err := module.New(id)
		if err != nil {
			t.Fatal(err)
		}
		ke, ok := m.(module.KindEmitter)
		if !ok {
			continue
		}
		for _, k := range ke.Emits() {
			if !model.KnownKind(k) {
				t.Errorf("%s emits undeclared kind %q", id, k)
			}
		}
	}
}
