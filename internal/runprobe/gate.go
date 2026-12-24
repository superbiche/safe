package runprobe

import (
	"os"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/runcli"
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

// WrapperHeader is the first two lines of an executable, empty when it cannot
// be a script. An error means that it could not be read, which is never "not
// a wrapper".
func WrapperHeader(path string) ([][]byte, error) { return wrapperHeader(path) }
