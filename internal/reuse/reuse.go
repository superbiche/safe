// Package reuse copies the dependencies another checkout of the same
// repository already installed on this machine: vendor/ of Composer and
// node_modules/ of any JavaScript package manager.
//
// It copies bytes this machine already has. It asks no registry, runs no
// package manager, no script and no audit, and says so. What it does check is
// that the bytes are what the lockfile of both checkouts describes, and that
// they are still those of the first reuse from that checkout. Where that
// evidence is missing the operator decides at their terminal.
package reuse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// project is one ecosystem of the checkout the command runs in.
type project struct {
	g   *gate.Gate
	ctx context.Context

	target    string
	ecosystem string   // composer or node
	tree      string   // vendor or node_modules
	locks     []string // the lockfiles, which the source must have too
	lock      string   // their digest

	repository, prefix, top string

	source  string
	primary string // the lockfile the trees are checked against

	dry, enabled bool
	overrides    []string // the gaps the operator accepted
	published    string   // what this run reused
}

// refusal ends the reuse of a tree. An empty text means the program was asked
// to stop.
type refusal struct {
	code           int
	decision, text string
	absent         bool // there is no tree to copy: the other one is reused all the same
}

func (r *refusal) Error() string { return r.text }

func refuse(decision, format string, args ...any) error {
	return &refusal{code: host.Policy, decision: decision, text: fmt.Sprintf(format, args...)}
}

// noSource says that no checkout, or not the named one, has the tree to copy.
func noSource(decision, format string, args ...any) error {
	return &refusal{code: host.Policy, decision: decision, text: fmt.Sprintf(format, args...), absent: true}
}

func asRefusal(err error) *refusal {
	if r, ok := errors.AsType[*refusal](err); ok {
		return r
	}
	return &refusal{code: host.Policy, decision: "REFUSED_REUSE_FAILED", text: err.Error()}
}

// Run is "safe install --reuse". from is the checkout to copy from, empty to
// look for one.
func Run(h *host.Host, from string, dry bool) int {
	ctx, release := host.Stoppable()
	defer release()
	g := gate.New(h)
	p := &project{g: g, ctx: ctx, dry: dry}
	err := p.run(from)
	if code := host.Stopped(ctx); code != 0 {
		return code
	}
	if err == nil {
		return 0
	}
	r := asRefusal(err)
	if r.decision != "" {
		g.Log("reuse:"+p.ecosystem, p.target, r.decision, "")
	}
	kept := ""
	if p.published != "" {
		kept = "; " + p.published + " was reused and stays in place"
	}
	return h.Refuse(r.code, "safe: BLOCKED reuse — %s%s; details: safe explain", r.text, kept)
}

func (p *project) run(from string) error {
	p.ecosystem = "composer"
	here, err := os.Getwd()
	if err == nil {
		here, err = filepath.EvalSymlinks(here)
	}
	if err != nil {
		return refuse("REFUSED_REUSE_NO_PROJECT", "the current directory cannot be read (%v)", err)
	}
	p.target = here
	var ecosystems []string
	if isFile(here+"/composer.json") && isFile(here+"/composer.lock") {
		ecosystems = append(ecosystems, "composer")
	}
	if isFile(here+"/package.json") && len(lockfilesIn(here)) > 0 {
		ecosystems = append(ecosystems, "node")
	}
	if len(ecosystems) == 0 {
		return refuse("REFUSED_REUSE_NO_PROJECT", "%s has no committed lockfile reuse covers (composer.json with composer.lock, or package.json with package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, bun.lock or bun.lockb)", here)
	}

	// The rule of the machine, or the operator at a terminal. Asked first: a
	// session without either learns it before any work.
	p.enabled = p.g.Config("install", "reuse", "enabled") == true
	if !p.enabled && !p.dry && !p.g.Host.OperatorTerminal() {
		return &refusal{code: host.Operator, decision: "REFUSED_REUSE_POLICY_OFF", text: "reuse of installed dependencies is not enabled on this host (install.reuse.enabled), so an operator confirms it at an interactive terminal; to allow: ask the operator to run it, or to enable the rule for this host"}
	}
	if p.repository, p.prefix, err = p.identity(here); err == nil {
		p.top, err = p.line(here, "rev-parse", "--show-toplevel")
	}
	if err != nil {
		return refuse("REFUSED_REUSE_NO_REPOSITORY", "%s is not inside a git checkout, so no other checkout of the same repository can vouch for its dependencies", here)
	}

	// A tree that is there is left as it is. Only when nothing is left to copy
	// is that a refusal.
	var todo, present []string
	for _, name := range ecosystems {
		if tree := treeOf(name); free(here + "/" + tree) {
			todo = append(todo, name)
		} else {
			present = append(present, tree)
		}
	}
	if len(todo) == 0 {
		p.ecosystem = ecosystems[0]
		return refuse("REFUSED_REUSE_TARGET_EXISTS", "%s/%s already exists and reuse never overwrites; to allow: remove it yourself, then retry", here, present[0])
	}
	for _, tree := range present {
		p.say("safe install: %s/%s already exists; reuse never overwrites, so it is left as it is", here, tree)
	}
	return p.each(todo, from)
}

// each reuses one tree after the other. A tree with nothing to copy from is
// named and holds the others back no more than one that is there already. Any
// other refusal is that of the command, once every tree had its turn.
func (p *project) each(ecosystems []string, from string) error {
	var missing, refused []*refusal
	for _, name := range ecosystems {
		p.ecosystem, p.tree, p.source, p.primary, p.overrides = name, treeOf(name), "", "", nil
		err := p.one(from)
		if p.ctx.Err() != nil {
			return err
		}
		if err == nil {
			if !p.dry {
				p.published = strings.TrimPrefix(p.published+" and "+p.tree+"/", " and ")
			}
			continue
		}
		r := asRefusal(err)
		p.g.Log("reuse:"+name, p.target, r.decision, "")
		if r.absent {
			missing = append(missing, r)
		} else {
			refused = append(refused, r)
		}
	}
	if len(refused) == 0 && len(missing) < len(ecosystems) {
		for _, r := range missing {
			p.say("safe install: not reused: %s", r.text)
		}
		return nil
	}
	all := &refusal{code: host.Policy}
	var texts []string
	for _, r := range append(refused, missing...) {
		if r.code == host.Operator {
			all.code = host.Operator
		}
		if !slices.Contains(texts, r.text) {
			texts = append(texts, r.text)
		}
	}
	all.text = strings.Join(texts, "; and ")
	return all
}

func treeOf(ecosystem string) string {
	if ecosystem == "node" {
		return "node_modules"
	}
	return "vendor"
}

// one reuses the tree of one ecosystem.
func (p *project) one(from string) error {
	if p.locks = []string{"composer.lock"}; p.ecosystem == "node" {
		p.locks = lockfilesIn(p.target)
	}
	var err error
	if p.lock, err = p.lockDigest(p.target); err != nil {
		return refuse("REFUSED_REUSE_LOCK_MISMATCH", "%s cannot be read (%v)", strings.Join(p.locks, " + "), err)
	}
	if err := p.findSource(from); err != nil {
		return err
	}
	if err := p.checkSource(); err != nil {
		return err
	}
	dirs := []string{"vendor"}
	p.primary = "composer.lock"
	if p.ecosystem == "node" {
		p.primary = primaryLockfile(p.source)
		dirs = p.moduleDirs()
		for _, dir := range dirs {
			if !free(p.target + "/" + dir) {
				return refuse("REFUSED_REUSE_TARGET_EXISTS", "%s/%s already exists and reuse never overwrites; to allow: remove it yourself, then retry", p.target, dir)
			}
		}
	}
	c := p.describe(dirs)
	if c.problem != "" {
		if err := p.gap("the installed tree in " + p.source + ": " + c.problem); err != nil {
			return err
		}
		p.overrides = append(p.overrides, c.problem)
	}
	p.sayPlan(c)
	if p.dry {
		return p.rehearse(c)
	}
	if !p.enabled {
		if p.g.Ask("safe: copy this installed tree into %s? [y/N] ", p.target+"/"+p.tree) != gate.Yes {
			return refuse("REFUSED_REUSE_DECLINED", "declined at the terminal; nothing was copied")
		}
	}
	return p.copy(c)
}

// findSource takes the named checkout, or the first other one, the main
// checkout before the others, that has a tree of the very same lockfile.
func (p *project) findSource(from string) error {
	if from != "" {
		source, err := filepath.EvalSymlinks(from)
		if err == nil {
			source, err = filepath.Abs(source)
		}
		if info, statErr := os.Stat(from); err != nil || statErr != nil || !info.IsDir() {
			return refuse("REFUSED_REUSE_SOURCE", "--reuse-from %s is not a directory", from)
		}
		p.source = source
		return nil
	}
	list, _ := p.git(p.target, "worktree", "list", "--porcelain", "-z").Output()
	looked := 0
	for field := range strings.SplitSeq(string(list), "\x00") {
		dir, ok := strings.CutPrefix(field, "worktree ")
		if !ok {
			continue
		}
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			dir = real
		}
		if dir == p.top {
			continue
		}
		looked++
		dir = filepath.Join(dir, p.prefix)
		if !p.installedIn(dir) {
			continue
		}
		if lock, err := p.lockDigest(dir); err == nil && lock == p.lock {
			p.source = dir
			return nil
		}
	}
	return noSource("REFUSED_REUSE_NO_SOURCE", "none of the %d other checkout(s) of this repository holds an installed %s/ for this %s (sha256 %s); to allow: install once in the main checkout, or name a checkout with --reuse-from",
		looked, p.tree, strings.Join(p.locks, " + "), p.lock[:12])
}

func (p *project) installedIn(dir string) bool {
	if p.ecosystem == "composer" {
		return isFile(dir+"/vendor/composer/installed.json") && isFile(dir+"/composer.lock")
	}
	info, err := os.Lstat(dir + "/node_modules")
	return err == nil && info.IsDir() && isFile(dir+"/package.json") && slices.Equal(lockfilesIn(dir), p.locks)
}

// checkSource holds the source to this repository, this user and this
// lockfile.
func (p *project) checkSource() error {
	source := p.source
	if source == p.target {
		return refuse("REFUSED_REUSE_SOURCE", "the source and the target are the same directory")
	}
	if repository, prefix, err := p.identity(source); err != nil || repository != p.repository || prefix != p.prefix {
		return refuse("REFUSED_REUSE_PROVENANCE", "%s is not the same project in a checkout of this repository, so its dependencies cannot vouch for this one", source)
	}
	if p.ecosystem == "composer" {
		if !p.installedIn(source) {
			return noSource("REFUSED_REUSE_SOURCE", "%s has no installed vendor/ (composer.lock and vendor/composer/installed.json are both required)", source)
		}
	} else {
		if !exists(source + "/node_modules") {
			return noSource("REFUSED_REUSE_SOURCE", "%s has no installed node_modules/", source)
		}
		// Its loader encodes paths of the checkout: a copy would lead back.
		if exists(source+"/.pnp.cjs") || exists(source+"/.pnp.js") {
			return noSource("REFUSED_REUSE_UNSUPPORTED", "%s is a Yarn Plug'n'Play install, which reuse does not cover; to allow: run the gated install (yarn install) in this checkout", source)
		}
	}
	info, err := os.Lstat(source + "/" + p.tree)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return refuse("REFUSED_REUSE_PROVENANCE", "%s/%s is a symlink or belongs to another user", source, p.tree)
	}
	if p.ecosystem == "node" {
		if locks := lockfilesIn(source); !slices.Equal(locks, p.locks) {
			names := strings.Join(locks, ",")
			if names == "" {
				names = "no lockfile"
			}
			return noSource("REFUSED_REUSE_LOCK_MISMATCH", "%s carries %s and this project %s; different lockfiles are a new install, not a reuse", source, names, strings.Join(p.locks, ","))
		}
	}
	if lock, _ := p.lockDigest(source); lock != p.lock {
		return noSource("REFUSED_REUSE_LOCK_MISMATCH", "%s differs between %s (sha256 %.12s) and this project (sha256 %.12s); a changed lockfile is a new install, not a reuse", strings.Join(p.locks, " + "), source, lock, p.lock)
	}
	return nil
}

// contents is what is copied from the source, and what is said of it.
type contents struct {
	dirs     []string // the trees, relative to the project
	base     string   // what items are relative to
	items    []string
	caches   []string // in base, never copied
	problem  string
	packages int
	dev      bool
	format   string
	skipped  []string
	scripts  []string
	autoload string // "same" or "differs", for Composer
}

func (p *project) describe(dirs []string) contents {
	c := p.inspect(dirs)
	if p.ecosystem == "node" {
		c.scripts = installScripts(p.target)
	} else if c.autoload = "differs"; sameAutoload(p.source, p.target) {
		c.autoload = "same"
	}
	return c
}

func (p *project) inspect(dirs []string) contents {
	c := contents{dirs: dirs, base: p.source}
	if p.ecosystem == "node" {
		c.items, c.skipped = p.moduleItems(dirs)
		problem, report := p.modulesProblem(p.source, dirs)
		c.problem, c.packages, c.format = problem, report.Installed, report.Format
		return c
	}
	vendor := p.source + "/vendor"
	c.base, c.caches, c.problem = vendor, composerCaches, p.vendorProblem(vendor)
	inv, _ := readInventory(vendor)
	if inv.Packages != nil {
		c.packages = len(*inv.Packages)
	}
	c.dev, c.items = inv.Dev, vendorItems(vendor, inv)
	c.skipped = vendorSkipped(vendor, c.items)
	return c
}

func (p *project) sayPlan(c contents) {
	label := ""
	if p.ecosystem == "node" {
		label = " (node_modules)"
	}
	p.say("safe install: reuse of installed dependencies%s — %s", label, p.target)
	p.say("  source:    %s", p.source)
	p.say("  lockfile:  %s sha256 %s (identical)", p.primary, p.lock)
	matches, skipped := "matches", "in vendor/ but not in the inventory"
	if c.problem != "" {
		matches = "does NOT match"
	}
	if p.ecosystem == "node" {
		skipped = "tool caches"
		p.say("  packages:  %d installed (%s), the tree %s the lockfile", c.packages, c.format, matches)
		p.say("  trees:     %s", strings.Join(c.dirs, ", "))
	} else {
		dev := "NOT installed in the source"
		if c.dev {
			dev = "included"
		}
		p.say("  packages:  %d installed, inventory %s the lockfile (dev packages: %s)", c.packages, matches, dev)
	}
	if len(c.skipped) > 0 {
		p.say("  skipped:   %s (%s; not copied)", strings.Join(c.skipped, ","), skipped)
	}
	if len(c.scripts) > 0 {
		p.say("  scripts:   not run — package.json declares %s; run it yourself if this checkout needs it", strings.Join(c.scripts, ", "))
	}
	p.say("  audit:     not run — reuse copies what is already on this machine; audit it with: safe audit repo-audit .")
	switch c.autoload {
	case "differs":
		p.say("  next:      composer dump-autoload — required: the autoload rules of composer.json differ from the source, so the copied autoloader misses this checkout's classes")
	case "same":
		p.say("  next:      composer dump-autoload — the copied autoloader lists the source checkout's own classes; regenerate it for this branch")
	}
}

func (p *project) say(format string, args ...any) {
	fmt.Fprintf(p.g.Host.Stdout, format+"\n", args...)
}

func (p *project) status() string {
	return "reused-existing-" + strings.ReplaceAll(p.tree, "_", "-")
}

// gap is evidence that is missing. It is the operator's decision, never a dead
// end: nil means they accepted it.
func (p *project) gap(problem string) error {
	if !p.dry && p.g.Host.OperatorTerminal() {
		p.g.Host.Printf("safe: reuse evidence gap: %s\n", problem)
		if p.g.Ask("safe: copy it anyway, recorded as an operator override? [y/N] ") == gate.Yes {
			return nil
		}
		return refuse("REFUSED_REUSE_DECLINED", "%s; declined at the terminal; nothing was copied", problem)
	}
	return &refusal{code: host.Operator, decision: "REFUSED_REUSE_EVIDENCE", text: problem + "; to allow: reinstall in the source checkout, or the operator accepts it at an interactive terminal (safe install --reuse)"}
}

func (p *project) store() string { return p.g.Host.Roots.Data + "/install/reuse" }

// baselineFile is where the baseline of the source is, without its extension.
func (p *project) baselineFile() string {
	return baselinePath(p.store(), p.source, p.ecosystem)
}

func baselinePath(store, source, ecosystem string) string {
	key := source
	if ecosystem == "node" {
		key = "node:" + key
	}
	return store + "/baselines/" + digest([]byte(key))[:32]
}

// rehearse is --dry-run: everything but the copy.
func (p *project) rehearse(c contents) error {
	m, err := readManifest(c.base, c.items, c.caches)
	if err != nil {
		return p.gap("not every file in " + p.source + "/" + p.tree + " could be read and hashed")
	}
	state, _, _ := compare(p.baselineFile(), m, p.lock, c.caches)
	switch state {
	case changed:
		return p.gap("the installed tree in " + p.source + " changed since its baseline")
	case corrupt:
		return p.gap("the integrity baseline recorded for " + p.source + " is unreadable")
	}
	p.g.Log("reuse:"+p.ecosystem, p.target, "REUSE_DRY_RUN", "source="+p.source+" baseline="+state)
	p.say("  integrity: baseline %s", state)
	p.say("  status:    dry run — nothing copied (would end as %s)", p.status())
	return nil
}

// lockDigest identifies the lockfiles of a checkout: the digest of the only
// one, or of the list of names and digests.
func (p *project) lockDigest(dir string) (string, error) {
	list := ""
	for _, name := range p.locks {
		sum, err := hashFile(dir + "/" + name)
		if err != nil {
			return "", err
		}
		if len(p.locks) == 1 {
			return sum, nil
		}
		list += name + " " + sum + "\n"
	}
	return digest([]byte(list)), nil
}

// identity is the repository a directory is a checkout of, and where in it.
func (p *project) identity(dir string) (repository, prefix string, err error) {
	repository, err = p.line(dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", "", err
	}
	if repository, err = filepath.EvalSymlinks(repository); err != nil {
		return "", "", err
	}
	prefix, err = p.line(dir, "rev-parse", "--show-prefix")
	return repository, prefix, err
}

// git asks a checkout a question. Its own configuration can name programs git
// would run to answer: a file monitor and hooks. Neither is needed here.
func (p *project) git(dir string, args ...string) *exec.Cmd {
	return p.g.Host.Command(p.ctx, "git", append([]string{"-C", dir, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
}

func (p *project) line(dir string, args ...string) (string, error) {
	out, err := p.git(dir, args...).Output()
	return strings.TrimSuffix(string(out), "\n"), err
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// free reports whether a tree can be published at path: nothing is there, or
// an empty directory.
func free(path string) bool {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) == 0
}

func within(path, dir string) bool { return strings.HasPrefix(path, dir+"/") }

func writeJSON(path string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o600)
}
