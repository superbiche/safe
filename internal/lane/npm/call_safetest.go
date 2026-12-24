//go:build linux && safetest

package npm

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/lane"
)

// Call is lane.Call for npm.
func Call(g *gate.Gate, name string, args []string) int {
	return lane.Call(g, &command{}, name, args)
}
