// Package audittool is what the two halves of safe-audit share: the package
// audits (internal/pkgaudit) and the scans (internal/treescan). It finds the
// tools an audit starts, starts them in the right environment, and prints the
// messages of the program.
//
// A tool is found by its class in share/tools.list. A scanner comes from the
// tool cache or from the directories scanners are installed in, never from
// the caller's PATH: a program that a project puts first there must not play
// the part of the check. A package manager is the caller's own, and is found
// where the caller finds it.
package audittool

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/wrapper"
	"github.com/superbiche/safe/share"
)

// Finder answers where a tool is on this machine. Make a new one after the
// tool cache changed.
type Finder struct {
	auditmachine.Resolver
	h *host.Host

	mu      sync.Mutex
	started map[string]string // what started answered, by name
}

// New reads the tool cache of this machine. A cache that cannot be read hides
// no tool: the directories are still searched.
func New(h *host.Host) *Finder {
	var tools []auditmachine.Tool
	for _, row := range share.Tools() {
		tools = append(tools, auditmachine.Tool{
			Name: row.Name, Class: row.Class, Package: row.Package, Debian: row.Debian, When: row.When, Feature: row.Feature,
		})
	}
	// No PATH at all is the system's. An empty one names the current directory.
	caller, ok := h.Caller.Lookup("PATH")
	if !ok {
		caller = host.SystemPath()
	}
	f := &Finder{h: h, Resolver: auditmachine.Resolver{
		Tools: tools, System: host.SystemPath(), Caller: caller, Dirs: ProbeDirs(h),
	}}
	config := h.Roots.Config + "/audit"
	machine := "local"
	if machines, err := auditmachine.Load(config + "/machines.json"); err == nil {
		machine = machines.Local()
	}
	if cache, err := auditmachine.ReadCache(config + "/tools.json"); err == nil {
		f.Cached, _ = cache.Get(machine)
	}
	return f
}

// ProbeDirs are the directories a scanner is installed in on a machine safe
// manages. Agents, CI steps and Makefiles run with a short PATH that has none
// of them, and a scanner that is not found looks like a finding.
func ProbeDirs(h *host.Host) []string {
	home := h.Roots.Home
	dirs := []string{
		home + "/.local/bin", home + "/.npm-global/bin", home + "/go/bin",
		home + "/.cargo/bin", home + "/.local/share/mise/shims",
	}
	if dir, ok := seam.Value("probe_dir"); ok {
		dirs = append([]string{dir}, dirs...)
	}
	return dirs
}

// Missing is a tool that its class does not find.
type Missing struct{ Name, Class string }

func (m *Missing) Error() string {
	return fmt.Sprintf("safe: %s: command not found (looked up per its class in the tools list: %s)", m.Name, m.Class)
}

// Command prepares a tool by name. A tool that is not found is reported by
// Run or Start as a *Missing, or as a *host.MissingTool for a plain one.
func (f *Finder) Command(ctx context.Context, name string, args ...string) *exec.Cmd {
	class := f.Class(name)
	if class == "plain" {
		return f.h.Command(ctx, name, args...)
	}
	path := f.Resolve(name)
	var cmd *exec.Cmd
	if class == "probed" {
		cmd = f.Probed(ctx, path, args...)
	} else {
		cmd = f.Delegate(ctx, path, args...)
	}
	if path == "" {
		cmd.Err = &Missing{name, class}
	}
	return cmd
}

// Probed prepares a scanner by its resolved path, or the program of that name
// that a scanner would start. It runs under the operator's home, where a
// version manager keeps its trust state and a toolchain its caches. What it
// starts by name comes from the directories of the operator and of the system,
// never from the caller's PATH, and is never a wrapper of safe: the gate would
// judge, and refuse, what the scanner reads to give its answer.
func (f *Finder) Probed(ctx context.Context, path string, args ...string) *exec.Cmd {
	names := []string{path}
	if strings.Contains(path, "/") {
		names = auditmachine.Needs(filepath.Base(path), path)
	}
	var first []string
	for _, name := range names {
		if dir := filepath.Dir(f.startedByScanner(ctx, name)); filepath.IsAbs(dir) && !slices.Contains(first, dir) {
			first = append(first, dir)
		}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = f.scannerEnv(first)
	return cmd
}

func (f *Finder) scannerEnv(first []string) []string {
	return withEnv(f.h.ToolEnv(), []string{
		"HOME=" + f.h.Roots.Home,
		"PATH=" + strings.Join(slices.Concat(first, f.ScannerDirs()), ":"),
	}, "NODE_OPTIONS")
}

// startedByScanner is the program that a scanner must find under that name
// when its directories hold a wrapper of safe first, and "" when they do not
// or when they hold no other. The version manager answers for the operator, in
// their home: a project's own configuration does not choose the program that
// answers for the check.
func (f *Finder) startedByScanner(ctx context.Context, name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if path, known := f.started[name]; known {
		return path
	}
	path := ""
	if wrapped, real := f.pastScannerWrapper(ctx, name); wrapped {
		path = real
	}
	if f.started == nil {
		f.started = map[string]string{}
	}
	f.started[name] = path
	return path
}

// pastScannerWrapper reports whether the first program of that name in a
// scanner's directories is a wrapper of safe, and which one is behind it.
func (f *Finder) pastScannerWrapper(ctx context.Context, name string) (wrapped bool, real string) {
	var dirs []string
	for _, dir := range f.ScannerDirs() {
		if filepath.IsAbs(dir) {
			dirs = append(dirs, dir)
		}
	}
	at := slices.IndexFunc(dirs, func(dir string) bool { return regular(dir + "/" + name) })
	if at < 0 {
		return false, ""
	}
	if header, err := wrapper.Read(dirs[at] + "/" + name); err != nil || !header.Wrapper {
		return false, ""
	}
	real, err := past(ctx, name, dirs, func() (string, error) {
		return past(ctx, "mise", dirs, nil, nil)
	}, func(ctx context.Context, mise string) *exec.Cmd {
		cmd := exec.CommandContext(ctx, mise, "which", name)
		cmd.Env = f.scannerEnv(nil)
		cmd.Dir = f.h.Roots.Home
		return cmd
	})
	if err != nil {
		return true, ""
	}
	if filepath.Base(real) != name {
		// Moved aside by the installer. PATH finds it where its link leads, when
		// it has its own name there.
		if real, err = filepath.EvalSymlinks(real); err != nil || filepath.Base(real) != name {
			return true, ""
		}
	}
	return true, real
}

// Unfound names the programs a scanner of this machine starts by name and does
// not find, or finds only as a wrapper of safe, though the caller's PATH has
// them.
func (f *Finder) Unfound(ctx context.Context) []string {
	var names []string
	for _, name := range f.Needed() {
		wrapped, real := f.pastScannerWrapper(ctx, name)
		found := real != "" || !wrapped && slices.ContainsFunc(f.ScannerDirs(), func(dir string) bool {
			return filepath.IsAbs(dir) && regular(dir+"/"+name)
		})
		if found {
			continue
		}
		if _, err := f.Manager(ctx, name, ""); err == nil {
			names = append(names, name)
		}
	}
	return names
}

// Delegate prepares a package manager by its resolved path, in the caller's
// environment: the registry it asks is the one an install would ask. The
// caller's PATH comes first.
func (f *Finder) Delegate(ctx context.Context, path string, args ...string) *exec.Cmd {
	// Not AsCaller: the caller's PATH may hold a relative entry.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = withEnv(StepEnv(f.h), []string{
		"PATH=" + f.Caller + ":" + strings.Join(f.Dirs, ":") + ":" + f.System,
	})
	return cmd
}

// withEnv returns env without the names of drop, with set replacing or adding.
func withEnv(env, set []string, drop ...string) []string {
	for _, entry := range set {
		name, _, _ := strings.Cut(entry, "=")
		drop = append(drop, name)
	}
	out := make([]string, 0, len(env)+len(set))
next:
	for _, entry := range env {
		for _, name := range drop {
			if strings.HasPrefix(entry, name+"=") {
				continue next
			}
		}
		out = append(out, entry)
	}
	return append(out, set...)
}
