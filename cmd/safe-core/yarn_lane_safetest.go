//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/yarn"
)

// safe-yarn-lane is Yarn's project lane in front of an ordinary gate that only
// says it was reached, by a status of its own.
func init() {
	ports["safe-yarn-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			g := gate.New(h)
			g.Tool = "yarn"
			return lane.Before(func(*gate.Gate, []string) int { return laneHandOver }, yarn.Covers, yarn.Run)(g, args)
		},
		covers: func(string, []string) bool { return true },
	}
}
