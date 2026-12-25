//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/bun"
)

// safe-bun-lane is Bun's project lane in front of a gate that only says it was
// reached, by a status of its own.
func init() {
	programs["safe-bun-lane"] = func(h *host.Host, _ string, args []string) int {
		g := gate.New(h)
		g.Tools["bun"] = lane.Before(func(*gate.Gate, []string) int { return laneHandOver }, bun.Covers, bun.Run)
		return g.Dispatch("bun", args)
	}
}
