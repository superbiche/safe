package audittool

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/wrapper"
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

const managerLimit = 30 * time.Second

// Manager finds the caller's own package manager: the first one on the
// caller's PATH that is not a wrapper of safe, so that an audit never enters
// the gate again. A shim that safe's mise wrapper serves would, so mise is
// asked for the tool it stands for, in dir, which keeps the version of the
// project.
func (f *Finder) Manager(ctx context.Context, name, dir string) (string, error) {
	return f.manager(ctx, name, dir, false)
}

func (f *Finder) manager(ctx context.Context, name, dir string, everyEntry bool) (string, error) {
	displaced := ""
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
		header, err := wrapper.Read(candidate)
		if err != nil {
			return "", ErrUnclassified
		}
		if !header.Wrapper {
			return candidate, nil
		}
		// The only installation of a tool can sit where its wrapper goes: the
		// installer moves it to <name>.original, and the gate starts it there
		// when PATH has no other.
		if original := candidate + ".original"; displaced == "" && regular(original) {
			if header, err := wrapper.Read(original); err == nil && !header.Wrapper {
				displaced = original
			}
		}
		if name == "mise" || header.Tool != "mise" {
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
		header, err = wrapper.Read(real)
		if err != nil {
			return "", ErrUnclassified
		}
		if !header.Wrapper {
			return real, nil
		}
	}
	if displaced != "" {
		return displaced, nil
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
