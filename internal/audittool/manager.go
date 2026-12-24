package audittool

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/host"
)

// Why the caller's package manager cannot be asked.
var (
	// ErrNoManager: the caller's PATH holds none, or only safe's wrappers.
	ErrNoManager = errors.New("not found on the caller's PATH")
	// ErrRelativeManager: the shim is served by a version manager that only a
	// relative PATH entry finds, which would be a file of the project.
	ErrRelativeManager = errors.New("a version manager found through a relative PATH entry (mise)")
	// ErrUnclassified: a candidate could not be read, so it may be safe's own
	// wrapper. It is not used, and nothing after it is.
	ErrUnclassified = errors.New("candidate could not be read to check for safe's wrapper marker")
)

// RelativeManagerHint goes with ErrRelativeManager.
const RelativeManagerHint = "put the manager's directory on PATH as an absolute entry before any empty or relative one"

const (
	wrapperMark   = "# safe-gate-wrapper"
	wrapperHeader = 4096
	managerLimit  = 30 * time.Second
)

// Manager finds the caller's own package manager: the first one on the
// caller's PATH that is not a wrapper of safe, so that an audit never enters
// the gate again. A shim that safe's mise wrapper serves would, so mise is
// asked for the tool it stands for, in dir, which keeps the version of the
// project.
func (f *Finder) Manager(ctx context.Context, name, dir string) (string, error) {
	return f.manager(ctx, name, dir, false)
}

func (f *Finder) manager(ctx context.Context, name, dir string, everyEntry bool) (string, error) {
	entries := strings.Split(f.Caller, ":")
	if last := len(entries) - 1; !everyEntry && entries[last] == "" {
		// A trailing empty entry never finds a package manager. The version
		// manager's lookup reads it, in order to refuse what it finds there.
		entries = entries[:last]
	}
	for _, entry := range entries {
		if entry == "" {
			entry = "."
		}
		candidate := entry + "/" + name
		if !regular(candidate) {
			continue
		}
		mark, err := WrapperMark(candidate)
		if err != nil {
			return "", ErrUnclassified
		}
		if mark == "" {
			return candidate, nil
		}
		if name == "mise" || !strings.HasPrefix(mark, wrapperMark+" ") || !strings.HasSuffix(mark, " tool=mise") {
			continue
		}
		mise, err := f.manager(ctx, "mise", "", true)
		if errors.Is(err, ErrUnclassified) {
			return "", err
		}
		if err != nil {
			continue
		}
		if !filepath.IsAbs(mise) {
			return "", ErrRelativeManager
		}
		real := f.which(ctx, mise, name, dir)
		if real == "" || real == candidate || !regular(real) {
			continue
		}
		mark, err = WrapperMark(real)
		if err != nil {
			return "", ErrUnclassified
		}
		if mark == "" {
			return real, nil
		}
	}
	return "", ErrNoManager
}

func (f *Finder) which(ctx context.Context, mise, name, dir string) string {
	ctx, cancel := context.WithTimeout(ctx, managerLimit)
	defer cancel()
	cmd := f.h.AsCaller(ctx, mise, "which", name)
	cmd.Env = StepEnv(f.h)
	cmd.Dir = dir
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	return lines[len(lines)-1]
}

func regular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && host.Executable(path)
}

// WrapperMark returns the line that marks a file as a wrapper of safe, from
// its first two lines, and "" for any other file. An error means that the
// file could not be read, which is not the same as no mark. A file that can
// be executed and not read is no script.
func WrapperMark(path string) (string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrPermission) && host.Executable(path) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(file, wrapperHeader))
	if err != nil {
		return "", err
	}
	if len(raw) == 0 && info.Size() > 0 {
		return "", io.ErrUnexpectedEOF
	}
	raw, _, _ = bytes.Cut(raw, []byte{0})
	mark := ""
	for i, line := range strings.SplitN(string(raw), "\n", 3) {
		if i < 2 && strings.Contains(line, wrapperMark) {
			mark = line
		}
	}
	return mark, nil
}
