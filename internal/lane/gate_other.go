//go:build !linux

package lane

import "github.com/superbiche/safe/internal/gate"

// Before leaves every command to the ordinary gate: the lane works on Linux
// only.
func Before(ordinary gate.Tool, _ func([]string) string, _ func(*gate.Gate, []string) gate.LaneResult) gate.Tool {
	return ordinary
}
