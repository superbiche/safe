//go:build !linux

package lane

import (
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// Before leaves every command to the ordinary gate: the lane works on Linux
// only.
func Before(ordinary gate.Tool, _ func([]string) string, _ func(*gate.Gate, []string) gate.LaneResult) gate.Tool {
	return ordinary
}

// ScanCommand is the hidden command of the process that scans a project after
// a command of the lane.
const ScanCommand = "scan-after-command"

// ScanProject has nothing to do where no lane runs.
func ScanProject(*host.Host, []string) int { return host.Policy }
