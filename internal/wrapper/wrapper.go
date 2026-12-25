// Package wrapper knows the small shell files safe puts on PATH in front of
// the package managers: how one is recognised, and which tools have one.
package wrapper

import (
	"bytes"
	"io"
	"os"
	"strings"
	"syscall"
)

// Tools are the names with a wrapper, in the order they are shown: the package
// managers with every name their package installs, and the programs that start
// a manager themselves (corepack, vp, mise).
var Tools = []string{"npm", "pnpm", "pn", "pnpx", "pnx", "yarn", "yarnpkg", "corepack", "bun", "vp", "vpx", "pip", "pip3", "uv", "cargo", "go", "composer", "mise"}

// Runners are the fetch-and-execute names linked to safe-run. pnpx and
// "bun x" are gate routes of the wrappers above.
var Runners = []string{"npx", "bunx", "uvx"}

// Probe is how much of a file is read to look for the marker.
const Probe = 4096

const marker = "# safe-gate-wrapper"

// Marker is the exact second line of the wrapper of a tool.
func Marker(tool string) string { return marker + " v1 tool=" + tool }

// State is the answer to "is this file one of safe's wrappers".
type State int

const (
	// Foreign: it is not, or there is no such file.
	Foreign State = iota
	// Ours: it is.
	Ours
	// Unreadable: the file could not be read, so nothing is known of it.
	Unreadable
)

// Marked reports whether path is the wrapper safe wrote for tool: a regular
// file, not a link, whose second line is exactly the marker. A file is
// replaced or removed only on this answer.
func Marked(path, tool string) State {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return Foreign
	}
	head, state := header(path)
	if state != Ours {
		return state
	}
	_, rest, ok := strings.Cut(head, "\n")
	second, _, _ := strings.Cut(rest, "\n")
	if ok && second == Marker(tool) {
		return Ours
	}
	return Foreign
}

// Is reports whether path leads to a wrapper of any tool and any version: the
// question when a real program is looked for on PATH. Links are followed.
func Is(path string) State {
	head, state := header(path)
	if state != Ours {
		return state
	}
	first, rest, _ := strings.Cut(head, "\n")
	second, _, _ := strings.Cut(rest, "\n")
	if strings.Contains(first, marker) || strings.Contains(second, marker) {
		return Ours
	}
	return Foreign
}

// RoutesRunner reports whether the mise wrapper at path hands a shim of that
// name to safe-run.
func RoutesRunner(path, runner string) State {
	head, state := header(path)
	if state != Ours {
		return state
	}
	for line := range strings.Lines(head) {
		names, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "__safe_runner_argv0s=(")
		names, closed := strings.CutSuffix(names, ")")
		if ok && closed && strings.Contains(" "+names+" ", " "+runner+" ") {
			return Ours
		}
	}
	return Foreign
}

// header reads the start of a file, up to a NUL byte. Ours means it was read.
// A program that can be executed and not read is no script, so no wrapper.
func header(path string) (string, State) {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return "", Foreign
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if info.Mode().IsRegular() && syscall.Access(path, 1) == nil {
			return "", Foreign
		}
		return "", Unreadable
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, Probe))
	if err != nil {
		return "", Unreadable
	}
	raw, _, _ = bytes.Cut(raw, []byte{0})
	return string(raw), Ours
}
