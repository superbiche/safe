//go:build !linux

package bun

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// Run refuses: a publication is safe only where a directory can be held open,
// locked and exchanged for another in one step.
func Run(g *gate.Gate, args []string) gate.LaneResult {
	if Covers(args) == "" {
		return gate.LaneResult{HandOver: true}
	}
	return gate.LaneResult{Code: g.Host.Refuse(host.Policy, "safe: BLOCKED bun [lane: project] — the project lane works on Linux only; the operator can turn it off (install.project_lane in the run configuration), then retry; details: safe explain")}
}
