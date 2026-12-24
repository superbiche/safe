//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/yarn"
)

// safe-yarn-lane is Yarn's project lane alone. In a layout of its suite the
// Bash gate starts it for a yarn command, and what the lane hands over ends in
// a status of its own.
func init() {
	ports["safe-yarn-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			g := gate.New(h)
			g.Tool = "yarn"
			if result := yarn.Run(g, args); !result.HandOver {
				return result.Code
			}
			return laneHandOver
		},
		covers: func(string, []string) bool { return true },
	}
}
