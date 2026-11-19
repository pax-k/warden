package main

import (
	"testing"

	"github.com/pax-k/warden/internal/config"
)

func TestAuditorNamed(t *testing.T) {
	rt := config.ModuleSpec{Module: "auditor.runtime"}
	named := config.ModuleSpec{Module: "auditor.listeners", Name: "ports"}
	for _, tt := range []struct {
		s     config.ModuleSpec
		names []string
		want  bool
	}{
		{rt, nil, true},
		{rt, []string{"runtime"}, true},
		{rt, []string{"auditor.runtime"}, true},
		{rt, []string{"updates"}, false},
		{named, []string{"ports"}, true},
		{named, []string{"listeners"}, true},
		{named, []string{"runtime", "sshd"}, false},
	} {
		if got := auditorNamed(tt.s, tt.names); got != tt.want {
			t.Errorf("auditorNamed(%s/%s, %v) = %v", tt.s.Module, tt.s.Name, tt.names, got)
		}
	}
}
