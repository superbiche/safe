// Package wrapper knows the small shell files safe puts on PATH in front of
// the package managers: how one is recognised, and which tools have one.
package wrapper

import (
	"bytes"
	"errors"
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

// Header is what the start of a file says of the wrappers of safe.
type Header struct {
	// Wrapper: one of the first two lines marks the file as a wrapper, of any
	// tool and any version.
	Wrapper bool
	// Tool is the tool its second line names. Empty for a file that is no
	// wrapper, and for one that does not name it on a whole line.
	Tool string

	second string // the second line, when the whole of it was read
}

// Of reports whether the second line is exactly the marker safe writes for
// that tool today.
func (h Header) Of(tool string) bool { return h.second == Marker(tool) }

// Read reads the header of a program, through links. An error means that the
// file could not be read, which is never "not a wrapper". A program that can be
// executed and not read is no script, so no wrapper.
func Read(path string) (Header, error) {
	text, cut, err := head(path)
	if err != nil {
		return Header{}, err
	}
	first, rest, _ := strings.Cut(text, "\n")
	second, _, ended := strings.Cut(rest, "\n")
	h := Header{Wrapper: strings.Contains(first, marker) || strings.Contains(second, marker)}
	// A line that stops where the reading stopped can be the start of a longer
	// one: it says that this is a wrapper, not of which tool.
	if ended || !cut {
		h.second = second
		if at := strings.LastIndex(second, " tool="); at > 0 && strings.HasPrefix(second, marker+" ") {
			h.Tool = second[at+len(" tool="):]
		}
	}
	return h, nil
}

// head is the text at the start of a regular file, up to a NUL byte. cut: the
// file goes on past it.
func head(path string) (text string, cut bool, err error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrPermission) {
		if info, statErr := os.Stat(path); statErr == nil && info.Mode().IsRegular() && syscall.Access(path, 1) == nil {
			return "", false, nil
		}
	}
	if err != nil {
		return "", false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, os.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, Probe))
	if err != nil {
		return "", false, err
	}
	if len(raw) == 0 && info.Size() > 0 {
		return "", false, io.ErrUnexpectedEOF
	}
	raw, _, binary := bytes.Cut(raw, []byte{0})
	return string(raw), !binary && info.Size() > Probe, nil
}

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

// state asks a question of a path that may hold anything, or nothing.
func state(path string, ours func() (bool, error)) State {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || err == nil && !info.Mode().IsRegular() {
		return Foreign
	}
	switch yes, err := ours(); {
	case err != nil:
		return Unreadable
	case yes:
		return Ours
	}
	return Foreign
}

// Marked reports whether path is the wrapper safe wrote for tool: a regular
// file, not a link, whose second line is exactly the marker. A file is
// replaced or removed only on this answer.
func Marked(path, tool string) State {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return Foreign
	}
	return state(path, func() (bool, error) {
		h, err := Read(path)
		return h.Of(tool), err
	})
}

// Is reports whether path leads to a wrapper of any tool and any version: the
// question when a real program is looked for on PATH. Links are followed.
func Is(path string) State {
	return state(path, func() (bool, error) {
		h, err := Read(path)
		return h.Wrapper, err
	})
}

// RoutesRunner reports whether the mise wrapper at path hands a shim of that
// name to safe-run.
func RoutesRunner(path, runner string) State {
	return state(path, func() (bool, error) {
		text, _, err := head(path)
		for line := range strings.Lines(text) {
			names, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "__safe_runner_argv0s=(")
			names, closed := strings.CutSuffix(names, ")")
			if ok && closed && strings.Contains(" "+names+" ", " "+runner+" ") {
				return true, err
			}
		}
		return false, err
	})
}
