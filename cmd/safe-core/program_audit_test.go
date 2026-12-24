package main

import (
	"testing"

	"github.com/superbiche/safe/internal/auditcli"
)

// The commands come from two files. One that neither has would start nothing.
func TestEveryCommandOfTheAuditorIsHere(t *testing.T) {
	for _, name := range auditcli.Commands() {
		if auditCommands[name] == nil {
			t.Errorf("%s has no implementation", name)
		}
	}
	if known := len(auditcli.Commands()); len(auditCommands) != known {
		t.Errorf("%d implementations for the %d commands the parser knows", len(auditCommands), known)
	}
}
