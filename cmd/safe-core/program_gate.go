package main

import (
	"encoding/json"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/misegate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/npm"
	"github.com/superbiche/safe/internal/lane/yarn"
)

// newGate wires the gate of every tool. The packages that build on
// internal/gate add theirs here: Tools["npm"], Tools["mise"] and Lane.
func newGate(h *host.Host) *gate.Gate {
	g := gate.New(h)
	g.Tools["npm"] = npmgate.Run
	g.Tools["mise"] = misegate.Tool
	g.Tools["yarn"] = lane.Before(g.Tools["yarn"], yarn.Covers, yarn.Run)
	g.Lane = npm.Run
	return g
}

// doctorReadings are what doctor asks of the gate. It starts each in a process
// of its own, which it can end when a version manager hangs.
var doctorReadings = map[string]command{
	"--lane-readiness-probe": func(h *host.Host, args []string) int {
		if len(args) != 1 {
			return h.Refuse(2, "safe doctor --lane-readiness-probe takes a scratch directory")
		}
		return answer(h, npm.Ready(newGate(h), args[0]))
	},
	"--manager-trust-probe": func(h *host.Host, args []string) int {
		return answer(h, npm.Trust(newGate(h)))
	},
}

func answer(h *host.Host, document any) int {
	if json.NewEncoder(h.Stdout).Encode(document) != nil {
		return 1
	}
	return 0
}

// gateCommand is "safe gate <tool> [--] <the command>", the line a wrapper
// runs.
func gateCommand(tool string) command {
	return func(h *host.Host, args []string) int {
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		h.MirrorStderr()
		return newGate(h).Dispatch(tool, args)
	}
}

func init() {
	for tool := range newGate(nil).Tools {
		gateTools[tool] = gateCommand(tool)
	}
}
