//go:build !linux

package uv

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// Covers: the lane publishes a tree in one step, which it can do on Linux only.
func Covers([]string) string { return "" }

func Run(g *gate.Gate, _ []string) gate.LaneResult {
	return gate.LaneResult{Code: g.Host.Refuse(host.Policy, "safe: BLOCKED uv [lane: project] — the project lane works on Linux only; details: safe explain")}
}

// Still: no uv of the lane works here.
func Still([]string) (int, bool) { return 0, false }
