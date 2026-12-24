package dispatch

import (
	"encoding/json"
	"fmt"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/npm"
)

// The readings of doctor that start the operator's version manager run in a
// process of their own, which doctor ends when it takes too long.
const (
	laneProbe  = "--lane-readiness-probe" // with the scratch directory doctor removes
	trustProbe = "--manager-trust-probe"
)

// readProbe prints one reading. The manager and npm have process groups of
// their own, which the signal of doctor does not reach: the reading ends them.
func readProbe(g *gate.Gate, name string, args []string) int {
	ctx, stop := host.Stoppable()
	defer stop()
	var reading any
	switch {
	case name == trustProbe && len(args) == 0:
		reading = npm.Trust(ctx, g)
	case name == laneProbe && len(args) == 1:
		g.Host.UseScratch(args[0])
		reading = npm.Ready(ctx, g)
	default:
		return fail(g.Host, "%s is a part of safe doctor", name)
	}
	if code := host.Stopped(ctx); code != 0 {
		return code
	}
	raw, err := json.Marshal(reading)
	if err != nil {
		return fail(g.Host, "doctor: %v", err)
	}
	fmt.Fprintf(g.Host.Stdout, "%s\n", raw)
	return 0
}
