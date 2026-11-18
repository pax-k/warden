package module

import (
	"context"
	"testing"
)

type dummy struct{}

func (dummy) Provision(context.Context, Deps, Config) error { return nil }

func TestRegistry(t *testing.T) {
	Register("test.dummy", func() Module { return dummy{} })
	if _, err := New("test.dummy"); err != nil {
		t.Fatal(err)
	}
	if _, err := New("test.missing"); err == nil {
		t.Fatal("expected error for unknown module")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic on duplicate registration")
		}
	}()
	Register("test.dummy", func() Module { return dummy{} })
}
