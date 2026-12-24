//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/npm"
)

// The statuses by which the Bash gate reads where a lane left a command.
const (
	laneUnresolved = 252
	laneHandOver   = 253
)

// safe-npm-lane is the project lane alone, for the suites: until the npm gate
// is Go, a layout made with SAFE_TEST_PORT=safe-npm-lane has the Bash gate
// start it in place of its own lane (safe_test_npm_lane in
// tests/lib/safe-core.sh). The first argument says whether the pass is the
// audit of `mise exec`.
func init() {
	ports["safe-npm-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			g := gate.New(h)
			g.AuditOnly = args[0] == "audit"
			g.Selectors.ProjectDir = args[1]
			switch result := npm.Run(g, args[2:]); {
			case result.HandOver:
				return laneHandOver
			case result.Unresolved:
				return laneUnresolved
			default:
				return result.Code
			}
		},
		covers: func(string, []string) bool { return true },
	}
}
