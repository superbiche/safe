package main

import (
	"io"

	"github.com/superbiche/safe/internal/gate"
)

// No package-manager arguments on the helper command line or in errors.
// Echo each word with its role so the gate can reject a shifted reply.
func gateTargets(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	words, ok := toolFields(in)
	if !ok {
		return 3
	}
	roles, ok := gate.Targets(args[0], words)
	if !ok {
		return 2
	}
	fields := []string{"gate-targets/1", args[0]}
	for i, role := range roles {
		fields = append(fields, role, words[i])
	}
	return writeToolFields(out, fields)
}
