package runprobe

import (
	"os"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/wrapper"
)

// GateTarget returns the original PATH spelling for exec and the audit
// decision. Unlike manager lookup, never skip an executable to find a
// wrapper farther down PATH. In particular a mise shim is not an npm gate.
func GateTarget(tool, path, self string) (string, string) {
	if !runcli.GatedTool(tool) || path == "" {
		return "", "GATE_TARGET_NOT_BOUND"
	}
	runner, _ := os.Stat(self)
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		// Cleaning a path containing symlink/.. can select another file.
		target := strings.TrimSuffix(dir, "/") + "/" + tool
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() || syscall.Access(target, 1) != nil {
			continue
		}
		if runner != nil && os.SameFile(info, runner) {
			return target, "GATE_TARGET_SELF"
		}
		header, err := wrapper.Read(target)
		if err != nil {
			return target, "GATE_TARGET_UNREADABLE"
		}
		if !header.Of(tool) {
			break
		}
		return target, "GATE_DELEGATION"
	}
	return "", "GATE_TARGET_NOT_BOUND"
}
