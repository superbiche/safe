package runprobe

import (
	"os"
	"slices"
	"strings"
	"syscall"
)

// Kept in sync with the installer and both shell entry points by drift.sh.
const gateTools = "npm pnpm pnpx yarn bun pip pip3 uv cargo go composer mise"

func GatedTool(name string) bool {
	return slices.Contains(strings.Fields(gateTools), name)
}

// GateTarget returns the original PATH spelling for exec and the audit
// decision. Unlike manager lookup, never skip an executable to find a
// wrapper farther down PATH. In particular a mise shim is not an npm gate.
func GateTarget(tool, path, self string) (string, string) {
	if !GatedTool(tool) || path == "" {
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
		lines, err := wrapperHeader(target)
		if err != nil {
			return target, "GATE_TARGET_UNREADABLE"
		}
		if len(lines) != 2 || string(lines[1]) != "# safe-gate-wrapper v1 tool="+tool {
			break
		}
		// A marker ending exactly at the read limit can be a prefix of
		// a longer line. Only a complete tool name authorizes delegation.
		if len(lines[0])+1+len(lines[1]) == wrapperHeaderLimit && info.Size() > wrapperHeaderLimit {
			break
		}
		return target, "GATE_DELEGATION"
	}
	return "", "GATE_TARGET_NOT_BOUND"
}
