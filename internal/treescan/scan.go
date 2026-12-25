package treescan

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/scancache"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/staging"
)

// Scan is repo-audit and machine-audit.
func Scan(h *host.Host, command string, args []string) int {
	return start(h, func(r *run) error {
		c, err := auditmachine.ParseScan(command, args, r.machinesFile())
		if err != nil {
			return err
		}
		if err := r.checkHosts(c.Targets); err != nil {
			return err
		}
		if c.Result != "" && len(c.Targets) > 1 {
			return errors.New("--result-out writes one result document; it cannot be combined with a multi-machine scan")
		}
		if c.Verbose {
			h.Caller.Set("SAFE_AUDIT_VERBOSE", "1")
		}
		return r.scanAll(command, c)
	})
}

// scanAll stops at the first machine whose scan failed.
func (r *run) scanAll(command string, c auditmachine.ScanCommand) error {
	for _, m := range c.Targets {
		label := "machine root " + gate.ShellWord(r.scanRoot(m))
		if c.Project != "" {
			label = "project " + gate.ShellWord(c.Project)
		}
		if command == "machine-audit" {
			label = m.Name + " " + label
		}
		audittool.Infof(r.h, "%s: starting %s", command, label)
		degraded, err := r.scan(m, c.Project, c)
		var code status
		switch {
		case errors.As(err, &code) && r.ctx.Err() == nil:
			audittool.Warnf(r.h, "%s: failed %s", command, label)
			return err
		case err != nil:
			return err
		case degraded != "":
			audittool.Warnf(r.h, "%s: finished %s with degraded coverage: %s", command, label, degraded)
		default:
			audittool.Infof(r.h, "%s: finished %s", command, label)
		}
	}
	return nil
}

func (r *run) scanRoot(m auditmachine.Machine) string {
	if m.Root != "" {
		return m.Root
	}
	return r.h.Roots.Home
}

// job is one scan: a tree of a machine, and how its files were reached.
type job struct {
	machine   string
	target    string // the path as the operator wrote it
	project   string // where that is, on this machine
	strategy  string
	mode      string
	fallback  bool // the root is a project even without a manifest
	options   auditmachine.ScanCommand
	private   *private
	inventory string // an SBOM made on the other machine
}

// scan audits one machine. degraded names the scanners whose coverage is not
// whole.
func (r *run) scan(m auditmachine.Machine, project string, options auditmachine.ScanCommand) (degraded string, err error) {
	target := project
	if target == "" {
		target = r.scanRoot(m)
	}
	view, err := privtrust.Load(privtrust.StoresForConfigRoot(r.h.Roots.Config))
	if err != nil {
		// What is not known to be private would be asked about in public.
		return "", fmt.Errorf("cannot read private-registry stores (%v); nothing was scanned: safe audit asks public services about every package it does not know as private", err)
	}
	filtered, err := r.scratch("private.")
	if err != nil {
		return "", err
	}
	j := job{machine: m.Name, target: target, mode: options.Mode, fallback: project != "", options: options, private: newPrivate(view, filtered)}
	if m.Kind == "ssh" {
		return r.scanRemote(m, j)
	}
	if err := r.detect(m, true); err != nil {
		return "", err
	}
	if err := r.coreTools(m, project); err != nil {
		return "", err
	}
	base, err := physical(target)
	if err != nil {
		return "", fmt.Errorf("cannot open the scan root %s", target)
	}
	j.strategy, j.project = "local-direct", base
	return r.scanTree(base, j)
}

func physical(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		return "", os.ErrInvalid
	}
	return path, nil
}

// scanTree audits a tree of this machine, or a copy of another machine's.
func (r *run) scanTree(base string, j job) (degraded string, err error) {
	c := &collector{h: r.h, ctx: r.ctx, tools: r.tools, work: r.work, private: j.private, pip: r.requirements(j.options), localDB: j.options.LocalGrypeDB}
	mode := j.mode
	if j.inventory != "" && mode == "full" {
		// The SBOM has the installed trees. The source scan keeps to what a scan
		// of this machine reads by default.
		mode = "first-party"
	}
	inv, err := c.discover(base, mode, j.fallback)
	if err != nil {
		return "", err
	}
	request := scancache.Request{Machine: j.machine, Target: j.target}
	var binding scancache.Binding
	_, fresh := seam.Kept("SAFE_AUDIT_SCAN_NO_CACHE")
	if j.mode == "deps" && !j.options.NoCache && !fresh {
		if binding, err = r.bind(request, base, inv, c); err != nil {
			audittool.Verbosef(r.h, "%s: scan cache: not used for this tree", j.machine)
		} else if r.replay(r.entry(request, binding), j) {
			return "", nil
		}
	}
	if err := r.projectTools(j, inv, c); err != nil {
		return "", err
	}
	ev := &evidence{}
	read, sources := base, inv.Sources
	switch {
	case j.inventory != "":
		if ev.SBOM, err = os.ReadFile(j.inventory); err != nil {
			return "", err
		}
	case j.mode != "full":
		if read, err = r.stage(base, inv, j.mode); err != nil {
			return "", err
		}
		sources = nil
	default:
		sources = nil
	}
	if err := c.collect(ev, base, read, inv, j.mode, sources); err != nil {
		return "", err
	}
	report, snapshot, err := r.publish(ev, j)
	if err != nil {
		return "", err
	}
	if binding.Key != "" {
		// The key and the exact set of paths must still be the ones this
		// result was made from.
		again, err := r.rebind(request, base, j, c)
		if err == nil && again == binding {
			err = r.entry(request, binding).Store(snapshot, time.Now())
		} else {
			err = errors.New("the evidence changed during the scan")
		}
		if err != nil {
			audittool.Verbosef(r.h, "%s: scan cache: result not stored: %v", j.machine, err)
		}
	}
	return report.Tools.DegradedSummary(), nil
}

// requirements resolves the files of --pip-requirement. repo-audit did it
// against the project. machine-audit takes them from where it was started.
func (r *run) requirements(options auditmachine.ScanCommand) []string {
	var files []string
	for _, file := range options.Requirements {
		if abs, err := filepath.Abs(file); err == nil && file != "" {
			files = append(files, abs)
		}
	}
	return files
}

// stage copies the files of the scan to a private directory, so that syft
// reads those and nothing else of the tree. It reads them on this machine and
// asks nobody, so they are the project's own, private packages included.
func (r *run) stage(base string, inv *discovery.Inventory, mode string) (string, error) {
	files := inv.Sources
	if mode == "deps" {
		files = inv.Manifests
	}
	dir, err := r.scratch("stage.")
	if err != nil {
		return "", err
	}
	dest := dir + "/tree"
	if err := staging.Local(base, dest, files, nil); err != nil {
		return "", fmt.Errorf("local staging failed (%v); this scan produced no verdict", err)
	}
	if len(files) == 0 {
		audittool.Warnf(r.h, "bounded %s scan found no project files under %s", mode, base)
	}
	return dest, nil
}

// The tools whose version decides what a cached result says.
var cachedTools = []string{"osv-scanner", "syft", "grype", "npm", "composer", "cargo-audit", "govulncheck", "pip-audit"}

func (r *run) bind(request scancache.Request, base string, inv *discovery.Inventory, c *collector) (scancache.Binding, error) {
	files := slices.Concat(inv.Lockfiles, inv.Manifests, c.pip)
	var reqSeeds []string
	for _, file := range inv.Manifests {
		if isRequirementsName(file) {
			reqSeeds = append(reqSeeds, file)
		}
	}
	for _, root := range inv.Roots {
		for _, name := range []string{"requirements.txt", "requirements-dev.txt"} {
			path := filepath.Join(root, name)
			if _, err := os.Stat(path); err == nil {
				reqSeeds = append(reqSeeds, path)
			} else if !os.IsNotExist(err) {
				return scancache.Binding{}, err
			}
		}
	}
	reqSeeds = append(reqSeeds, c.pip...)
	extra, err := requirementIncludes(reqSeeds)
	if err != nil {
		return scancache.Binding{}, err
	}
	files = append(files, extra...)
	in := scancache.Inputs{Root: base, Tools: map[string]string{}, Roots: inv.Roots, Files: files, NotEntered: inv.Remote}
	for _, tool := range cachedTools {
		in.Tools[tool] = r.tools.Resolve(tool)
	}
	if names := c.private.registered(); len(names) > 0 {
		in.Filter = &scancache.Filter{HasNamespace: true, Names: names}
	}
	return request.Bind(in)
}

func (r *run) rebind(request scancache.Request, base string, j job, c *collector) (scancache.Binding, error) {
	quiet := *c
	quiet.quiet = true
	inv, err := quiet.discover(base, j.mode, j.fallback)
	if err != nil {
		return scancache.Binding{}, err
	}
	return r.bind(request, base, inv, c)
}

func (r *run) entry(request scancache.Request, binding scancache.Binding) scancache.Entry {
	return scancache.Entry{Request: request, Key: binding.Key, Directory: r.data + "/scan-cache"}
}

// replay answers from a stored result of the same evidence.
func (r *run) replay(entry scancache.Entry, j job) bool {
	path, err := entry.Path()
	if err != nil {
		return false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	summary, err := entry.Replay(raw, time.Now())
	if err != nil {
		return false
	}
	if j.options.Result != "" && r.deliver(raw, j.options.Result) != nil {
		return false
	}
	_, err = io.WriteString(r.h.Stdout, summary)
	return err == nil
}

// discover lists the project files of a tree.
func (c *collector) discover(base, mode string, fallback bool) (*discovery.Inventory, error) {
	inv, err := discovery.Discover(base, discovery.Options{Home: c.h.Roots.Home, Source: mode == "source", FirstParty: mode == "first-party", Fallback: fallback})
	if err != nil {
		return nil, fmt.Errorf("project discovery failed (%v); this scan produced no verdict", err)
	}
	var outside []string
	if mode == "deps" {
		outside = inv.OutsideWorkspace(base)
	}
	if c.quiet {
		return &inv, nil
	}
	if n := len(inv.Nested); n > 0 {
		audittool.Infof(c.h, "discovery: skipped %d nested repositories (worktrees or clones); --verbose lists them", n)
	}
	if len(inv.Remote) > 0 {
		shown := make([]string, len(inv.Remote))
		for i, dir := range inv.Remote {
			shown[i] = gate.ShellWord(dir)
		}
		audittool.Infof(c.h, "discovery: did not enter %s: a network or cloud file system, or an automatic mount. To audit a project there: safe audit repo-audit <path>", strings.Join(shown, ", "))
	}
	if len(outside) > 0 {
		shown := make([]string, len(outside))
		for i, dir := range outside {
			rel, _ := filepath.Rel(base, dir)
			shown[i] = gate.ShellWord(rel)
		}
		audittool.Infof(c.h, "discovery: left out %s: a lockfile of its own, outside the workspace this project declares, so an install here does not read it. To audit one: safe audit repo-audit <path>", strings.Join(shown, ", "))
	}
	for _, list := range []struct {
		label string
		paths []string
	}{{"nested repo (skipped)", inv.Nested}, {"project root", inv.Roots}, {"lockfile", inv.Lockfiles}, {"manifest", inv.Manifests}, {"syft exclude", inv.Excludes}, {"source file", inv.Sources}} {
		c.verbosePaths(list.label, list.paths)
	}
	return &inv, nil
}

func (c *collector) verbosePaths(label string, paths []string) {
	const limit = 20
	audittool.Verbosef(c.h, "%s: %d", label, len(paths))
	for i, path := range paths {
		if i == limit {
			audittool.Verbosef(c.h, "%s: ... %d more", label, len(paths)-limit)
			return
		}
		audittool.Verbosef(c.h, "%s: %s", label, gate.ShellWord(path))
	}
}
