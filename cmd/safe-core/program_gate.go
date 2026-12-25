package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/misegate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/lane/bun"
	"github.com/superbiche/safe/internal/lane/cargo"
	"github.com/superbiche/safe/internal/lane/composer"
	"github.com/superbiche/safe/internal/lane/golang"
	"github.com/superbiche/safe/internal/lane/npm"
	"github.com/superbiche/safe/internal/lane/pnpm"
	"github.com/superbiche/safe/internal/lane/uv"
	"github.com/superbiche/safe/internal/lane/yarn"
)

// newGate wires the gate of every tool. The packages that build on
// internal/gate add theirs here: Tools["npm"], Tools["mise"], Lane, and the
// project lanes that stand before the gate of their tool.
func newGate(h *host.Host) *gate.Gate {
	g := gate.New(h)
	g.Tools["npm"] = npmgate.Run
	g.Tools["mise"] = misegate.Tool
	g.Tools["pnpm"] = lane.Before(g.Tools["pnpm"], pnpm.Covers, pnpm.Run)
	g.Tools["uv"] = lane.Before(g.Tools["uv"], uv.Covers, uv.Run)
	g.Tools["yarn"] = lane.Before(g.Tools["yarn"], yarn.Covers, yarn.Run)
	g.Tools["composer"] = lane.Before(g.Tools["composer"], composer.Covers, composer.Run)
	g.Tools["go"] = lane.Before(g.Tools["go"], golang.Covers, golang.Run)
	g.Tools["cargo"] = lane.Before(g.Tools["cargo"], cargo.Covers, cargo.Run)
	g.Lane, g.Closure = npm.Run, npm.Closure
	g.Tools["bun"] = lane.Before(g.Tools["bun"], bun.Covers, bun.Run)
	return g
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
	for _, tool := range newGate(nil).Names() {
		gateTools[tool] = gateCommand(tool)
	}
}
