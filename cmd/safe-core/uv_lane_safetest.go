//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/uv"
)

// safe-uv-lane is uv's project lane alone, for its suite: what
// leaves the lane ends in a status of its own.
func init() {
	ports["safe-uv-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			switch result := uv.Run(gate.New(h), args); {
			case result.HandOver:
				return laneHandOver
			case result.Unresolved:
				return laneUnresolved
			default:
				return result.Code
			}
		},
		covers: func(string, []string) bool { return true },
	}
}
