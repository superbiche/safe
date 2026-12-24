package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/npm"
)

// newGate wires the gate of every tool. The packages that build on
// internal/gate add theirs here: Tools["npm"], Tools["mise"] and Lane.
func newGate(h *host.Host) *gate.Gate {
	g := gate.New(h)
	g.Tools["npm"] = npmgate.Run
	g.Lane = npm.Run
	return g
}
