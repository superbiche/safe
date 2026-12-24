//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/pnpm"
)

// safe-pnpm-lane is pnpm's project lane in front of a gate that only says it
// was reached, by a status of its own.
func init() {
	ports["safe-pnpm-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			g := gate.New(h)
			g.Tools["pnpm"] = lane.Before(func(*gate.Gate, []string) int { return laneHandOver }, pnpm.Covers, pnpm.Run)
			return g.Dispatch("pnpm", args)
		},
		covers: func(string, []string) bool { return true },
	}
}
