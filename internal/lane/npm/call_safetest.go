//go:build linux && safetest

package npm

import (
	"fmt"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/lane"
)

// Call is lane.Call for npm, with the steps that are npm's own.
func Call(g *gate.Gate, name string, args []string) int {
	switch {
	case name == "write_probe_script" && len(args) == 1:
		if err := os.WriteFile(args[0], probeScript, 0o600); err != nil {
			g.Host.Errorf("%v", err)
			return 1
		}
		return 0
	case name == "never_keys":
		fmt.Println(strings.Join(neverKeys, "\n"))
		return 0
	case name == "remote_args" && len(args) == 2:
		// The frozen lines get none (TestEveryNpmLineHoldsTheLanesSettings).
		switch args[0] {
		case "projection", "bundle":
			for _, arg := range (lines{allowRemote: args[1] == "1"}).tarballs() {
				fmt.Println(arg)
			}
			return 0
		case "frozen_check", "frozen_install", "probe":
			return 0
		}
		return 1
	}
	return lane.Call(g, &command{}, name, args)
}
