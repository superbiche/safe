//go:build !linux

package npm

import (
	"context"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
)

// A publication is safe only where a directory can be held open, locked and
// exchanged for another in one step. Elsewhere the lane refuses: the operator
// can turn it off, and the ordinary gate says then that it judges less.
const elsewhere = "the project lane works on Linux only"

func Run(g *gate.Gate, args []string) gate.LaneResult {
	if npmgate.Parse(args).Global {
		return gate.LaneResult{HandOver: true}
	}
	return gate.LaneResult{Code: g.Host.Refuse(host.Policy, "safe: BLOCKED npm [lane: project] — %s; the operator can turn it off (install.project_lane in the run configuration), then retry; details: safe explain", elsewhere)}
}

func Closure(g *gate.Gate, name string, _, _ []string) int {
	g.Host.Errorf("safe: %s: what it brings with it is not judged: %s", npmgate.Clean(name), elsewhere)
	return 0
}

func Ready(context.Context, *gate.Gate) Readiness {
	return Readiness{State: "not_ready", Causes: []Cause{{Code: "unsupported_platform", Key: "platform", Detail: elsewhere, Remedy: "run npm project commands on Linux"}}}
}
