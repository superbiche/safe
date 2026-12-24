//go:build safetest

package main

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane/pnpm"
)

// safe-pnpm-lane is pnpm's project lane alone, for its suite: what leaves the
// lane ends in a status of its own.
func init() {
	ports["safe-pnpm-lane"] = port{
		start: func(h *host.Host, _ string, args []string) int {
			if result := pnpm.Run(gate.New(h), args); !result.HandOver {
				return result.Code
			}
			return laneHandOver
		},
		covers: func(string, []string) bool { return true },
	}
}
