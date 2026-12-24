//go:build linux && safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/npm"
)

// safe-lane-call runs one exchange of the npm project lane with the auditor,
// for the suites. The first argument names it.
func init() {
	ports["safe-lane-call"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			if len(args) == 0 {
				return 97
			}
			return npm.Call(gate.New(h), args[0], args[1:])
		},
		covers: func(string, []string) bool { return true },
	}
}
