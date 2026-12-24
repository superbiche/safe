//go:build linux

package lane

import (
	"github.com/superbiche/safe/internal/gate"
)

// Before puts a manager's lane in front of the ordinary gate of its tool.
// covers gives the full name of a command the lane judges, or "". The ordinary
// gate keeps the other commands, what the lane hands over, and everything when
// the operator turned the lane off.
func Before(ordinary gate.Tool, covers func(args []string) string, run func(*gate.Gate, []string) gate.LaneResult) gate.Tool {
	return func(g *gate.Gate, args []string) int {
		verb := covers(args)
		if verb == "" {
			return ordinary(g, args)
		}
		if g.Config("install", "project_lane") == false {
			g.Host.Errorf("safe: project lane: %s %s [lane: one-shot, the operator turned the project lane off in the configuration (install.project_lane is false)] — the closure is not judged on this route", g.Tool, verb)
			return ordinary(g, args)
		}
		result := run(g, args)
		if !result.HandOver {
			return result.Code
		}
		if result.Args != nil {
			args = result.Args
		}
		return ordinary(g, args)
	}
}
