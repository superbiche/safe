//go:build !linux

package cargo

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// Covers: the lane publishes files in one step, which it can do on Linux only.
func Covers([]string) string { return "" }

// Expanded leaves aliases to cargo.
func Expanded(tool gate.Tool) gate.Tool { return tool }

func Run(g *gate.Gate, _ []string) gate.LaneResult {
	return gate.LaneResult{Code: g.Host.Refuse(host.Policy, "safe: BLOCKED cargo [lane: project] — the project lane works on Linux only; details: safe explain")}
}
