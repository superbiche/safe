package runconfig

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/jsonfile"
)

// ErrSystemDir is a preflight result only. The public command can still
// use its existing sudo path. Never hand off after starting any moves.
var ErrSystemDir = errors.New("runner directory requires privileges")

var linkNames = []string{"npx", "bunx", "uvx"}

const (
	linkInfo = "\033[36msafe run:\033[0m "
	linkWarn = "\033[33msafe run:\033[0m "
)

// LinkTarget describes a runner move and whether its backup already exists.
type LinkTarget struct {
	Name, Path string
	Preserve   bool
}

func executable(path string) bool {
	s, err := os.Stat(path)
	return err == nil && s.Mode().IsRegular() && syscall.Access(path, 1) == nil
}

// Keep symlink/.. components, but never save a path relative to the
// directory of a future unlink invocation. Never execute a candidate.
func lookupRunner(path, name string) (string, error) {
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			dir = "."
		}
		candidate := strings.TrimSuffix(dir, "/") + "/" + name
		if !executable(candidate) {
			continue
		}
		return absoluteRunner(candidate)
	}
	return "", nil
}

func absoluteRunner(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return cwd + "/" + path, nil
}

func pointsTo(path, target string) bool {
	dest, err := os.Readlink(path)
	if err != nil {
		return false
	}
	if dest == target {
		return true
	}
	a, err := filepath.EvalSymlinks(path)
	b, e := filepath.EvalSymlinks(target)
	return err == nil && e == nil && a == b
}

func checkDir(path string) error {
	dir, _ := filepath.Split(path)
	if err := syscall.Access(dir, 2); err != nil {
		if errors.Is(err, syscall.EACCES) {
			return ErrSystemDir
		}
		return err
	}
	return nil
}

func readLinkConfig(file string) ([]byte, Config, error) {
	raw, err := jsonfile.ReadRegular(file)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := parseConfig(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read runner configuration %s", file)
	}
	return raw, cfg, nil
}

// NeedsSystemDir repeats only the read-only part of the writer's preflight.
// The writer has released its lock. A stale handoff must not start a second
// transaction if the selected runners no longer require privileges.
func NeedsSystemDir(file, bin, path, verb string) bool {
	_, err := planLinks(file, bin, path, verb, io.Discard, checkDir)
	return errors.Is(err, ErrSystemDir)
}

// SystemLinkPlan runs under the shell's configuration lock after handoff.
// Check every destination, including those after the first system directory.
// Only the shell performs moves or requests privileges.
func SystemLinkPlan(file, bin, path, verb string, notes io.Writer) ([]LinkTarget, error) {
	return planLinks(file, bin, path, verb, notes, func(p string) error {
		err := checkDir(p)
		if errors.Is(err, ErrSystemDir) {
			return nil
		}
		return err
	})
}

func planLinks(file, bin, path, verb string, notes io.Writer, directory func(string) error) ([]LinkTarget, error) {
	if !filepath.IsAbs(bin) || !filepath.IsAbs(file) {
		return nil, os.ErrInvalid
	}
	_, cfg, err := readLinkConfig(file)
	if err != nil {
		return nil, err
	}
	target := bin + "/safe-run"
	switch verb {
	case "unlink":
		return cfg.prepareRestores(target, notes, directory)
	case "link", "link-force":
		if !executable(target) {
			return nil, os.ErrNotExist
		}
		changes, err := cfg.prepareLinks(path, target, verb == "link-force", notes, directory)
		if err != nil {
			return nil, err
		}
		// Validate the remaining edits without announcing a write. The
		// shell owns publication and reports its own Volta cleanup.
		return changes, cfg.repairRunnerSettings(io.Discard)
	default:
		return nil, os.ErrInvalid
	}
}

// ChangeLinks holds the same lock as follow-signer and legacy runners.
func ChangeLinks(ctx context.Context, file, bin, path, verb string, stderr io.Writer) error {
	if !filepath.IsAbs(bin) || !filepath.IsAbs(file) {
		return os.ErrInvalid
	}
	return jsonfile.WithRegularLock(file, func() error {
		raw, cfg, err := readLinkConfig(file)
		if err != nil {
			return err
		}
		target := bin + "/safe-run"
		if verb == "unlink" {
			return restoreRunners(ctx, file, raw, cfg, target, stderr)
		}
		if verb != "link" && verb != "link-force" {
			return os.ErrInvalid
		}
		if !executable(target) {
			return fmt.Errorf("safe run compatibility binary not installed at %s. Run install.sh first.", target)
		}
		var notes strings.Builder
		changes, err := cfg.prepareLinks(path, target, verb == "link-force", &notes, checkDir)
		if err != nil {
			return err
		}
		if err := cfg.repairRunnerSettings(&notes); err != nil {
			return err
		}
		var tx linkTransaction
		defer tx.finish(stderr)
		for _, r := range changes {
			if err := ctx.Err(); err != nil {
				return err
			}
			backup := r.Path + ".original"
			if r.Preserve {
				if !executable(backup) {
					return fmt.Errorf("backup changed: %s", backup)
				}
				fmt.Fprintf(&notes, linkWarn+"%s: --force: overwriting current binary at %s; backup %s preserved\n", r.Name, r.Path, backup)
				backup = ""
			} else {
				fmt.Fprintf(&notes, linkInfo+"%s: backing up %s -> %s\n", r.Name, r.Path, backup)
			}
			if err := tx.link(r.Path, backup, target); err != nil {
				return err
			}
			fmt.Fprintf(&notes, linkInfo+"%s: linked %s -> safe run\n", r.Name, r.Path)
		}
		for _, name := range []string{"safe-npx", "safe-bunx", "safe-uvx", "safe-pipx-run"} {
			p := bin + "/" + name
			if !pointsTo(p, target) {
				if err := tx.link(p, "", target); err != nil {
					return err
				}
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := jsonfile.ReplaceValue(file, raw, cfg); err != nil {
			return err
		}
		tx.committed = true
		fmt.Fprint(stderr, notes.String())
		fmt.Fprintln(stderr, linkInfo+"link complete. Run: safe run status")
		fmt.Fprintln(stderr, linkInfo+"note: pipx was intentionally not linked. Use 'safe-pipx-run' for sandboxed pipx execution.")
		return nil
	})
}

func (cfg Config) prepareLinks(path, target string, force bool, notes io.Writer, directory func(string) error) ([]LinkTarget, error) {
	var changes []LinkTarget
	var conflicts []error
	for _, name := range linkNames {
		p, err := lookupRunner(path, name)
		if err != nil {
			return nil, err
		}
		if p == "" {
			fmt.Fprintf(notes, linkWarn+"%s: not found in PATH (skipping)\n", name)
			continue
		}
		if pointsTo(p, target) {
			fmt.Fprintf(notes, linkInfo+"%s: already linked to safe run (skipping %s)\n", name, p)
			continue
		}
		backup := p + ".original"
		_, err = os.Lstat(backup)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		preserve := err == nil
		if preserve && (!force || !executable(backup)) {
			conflicts = append(conflicts, fmt.Errorf("%s: %s already exists but %s is not a safe run symlink", name, backup, p))
			continue
		}
		if err := cfg.editRunner("save", name, backup); err != nil {
			return nil, err
		}
		changes = append(changes, LinkTarget{name, p, preserve})
	}
	if len(conflicts) > 0 {
		return nil, fmt.Errorf("%w\nrefusing to overwrite. Investigate, then re-run with --force if intended.", errors.Join(conflicts...))
	}
	for _, r := range changes {
		if err := directory(r.Path); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

func (cfg Config) repairRunnerSettings(notes io.Writer) error {
	for _, name := range []string{"npx", "bunx", "uvx", "pipx"} {
		saved, err := cfg.Setting(name)
		if err != nil {
			return err
		}
		if strings.Contains(saved, "/.volta/") {
			if err := cfg.editRunner("clear", name, ""); err != nil {
				return err
			}
			fmt.Fprintf(notes, linkInfo+"%s: cleared stale Volta runner path (%s)\n", name, saved)
		}
	}
	return cfg.editRunner("retire", "npx-volta", "")
}
