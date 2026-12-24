package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// newGate wires the gate of every tool. The packages that build on
// internal/gate add theirs here: Tools["npm"], Tools["mise"] and Lane.
func newGate(h *host.Host) *gate.Gate {
	return gate.New(h)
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
