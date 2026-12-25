package reuse

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
)

type receipt struct {
	Time       string   `json:"ts"`
	Version    string   `json:"safe_version"`
	Operation  string   `json:"operation"`
	Ecosystem  string   `json:"ecosystem"`
	Status     string   `json:"status"`
	Authorized string   `json:"authorized_by"`
	Overrides  []string `json:"operator_override"`
	Source     string   `json:"source"`
	Target     string   `json:"target"`
	Repository string   `json:"repository"`
	Lockfile   struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
	} `json:"lockfile"`
	Inventory any      `json:"inventory"`
	Skipped   []string `json:"skipped"`
	Integrity struct {
		State    string `json:"state"`
		Recorded string `json:"baseline_recorded_at"`
		Manifest string `json:"manifest_sha256"`
		Files    int    `json:"files"`
	} `json:"integrity"`
	Audit    string   `json:"audit"`
	Network  bool     `json:"network"`
	Manager  bool     `json:"package_manager"`
	Executed bool     `json:"scripts_executed"`
	Scripts  []string `json:"scripts_not_run,omitempty"`
	Autoload string   `json:"root_autoload,omitempty"`
	Next     []string `json:"next_steps,omitempty"`
}

// copy stages the tree inside the target, checks the copy itself, and renames
// it into place. The files are copies and never links to those of the source:
// a test run that rewrites a dependency must not reach the other checkout.
func (p *project) copy(c contents) (err error) {
	store := p.store()
	for _, dir := range []string{store + "/locks", store + "/baselines"} {
		if os.MkdirAll(dir, 0o755) != nil || syscall.Access(dir, 2) != nil {
			return refuse("REFUSED_REUSE_RECEIPT", "the receipt store %s is not writable; nothing was copied; fix its permissions, then retry", store)
		}
	}
	lock, err := os.OpenFile(store+"/locks/"+digest([]byte(p.target))[:16]+".lock", os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return refuse("REFUSED_REUSE_RECEIPT", "the receipt store %s is not writable; nothing was copied; fix its permissions, then retry", store)
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return refuse("REFUSED_REUSE_BUSY", "another reuse into %s is running; wait for it, then retry", p.target)
	}

	// A tree the project lane installed is one it recognises in the copy too.
	var known *projectlane.KnownTree
	state := p.g.Host.Roots.Data + "/project-lane/state"
	if len(p.overrides) == 0 {
		known = projectlane.FindTree(state, p.source, p.tree)
	}

	staging, err := os.MkdirTemp(p.target, ".safe-reuse.")
	if err != nil {
		return refuse("REFUSED_REUSE_COPY", "cannot create a staging directory in %s", p.target)
	}
	defer func() {
		if removed := removeTree(staging); err == nil && removed != nil {
			p.g.Host.Errorf("safe: reuse: the staging directory %s could not be removed: %v", staging, removed)
		}
	}()
	staged := staging
	if p.ecosystem == "composer" {
		staged = staging + "/vendor"
	}
	if err := p.stage(c, staging, staged); err != nil {
		return refuse("REFUSED_REUSE_COPY", "copying %s/%s failed; nothing was installed; check free space and permissions (%v)", p.source, p.tree, err)
	}

	// The copy is what lands, so it is the copy that is checked: the source can
	// have moved meanwhile.
	source, _ := p.lockDigest(p.source)
	target, _ := p.lockDigest(p.target)
	if source != p.lock || target != p.lock {
		return refuse("REFUSED_REUSE_LOCK_MISMATCH", "%s changed while copying; nothing was installed; retry", strings.Join(p.locks, " + "))
	}
	problem := ""
	if p.ecosystem == "composer" {
		problem = p.vendorProblem(staged)
	} else {
		problem, _ = p.modulesProblem(staged, c.dirs)
	}
	if problem != "" && problem != c.problem {
		return refuse("REFUSED_REUSE_COPY", "the source tree changed while copying (%s); nothing was installed; retry", problem)
	}

	r := receipt{
		Time: now(), Version: p.g.Host.Version, Operation: "reuse", Ecosystem: p.ecosystem, Status: p.status(), Authorized: "operator-terminal",
		Source: p.source, Target: p.target, Repository: p.repository, Skipped: append([]string{}, c.skipped...), Scripts: c.scripts, Autoload: c.autoload,
		Audit: "not run: reuse copies dependencies already on this machine",
	}
	if p.enabled {
		r.Authorized = "install.reuse.enabled"
	}
	if p.ecosystem == "composer" {
		r.Next = []string{"composer dump-autoload"}
		r.Inventory = map[string]any{"packages": c.packages, "dev": c.dev}
	} else {
		r.Inventory = map[string]any{"packages": c.packages, "format": c.format, "trees": c.dirs}
	}
	r.Lockfile.Name, r.Lockfile.SHA256 = p.primary, p.lock
	m, err := p.integrity(&r, staged, c)
	if err != nil {
		return err
	}
	r.Overrides = append([]string{}, p.overrides...)

	// Everything that can fail is written before the tree is published.
	receiptFile := fmt.Sprintf("%s/%s-%d-%s.json", store, time.Now().Format("20060102T150405"), os.Getpid(), p.ecosystem)
	pending := map[string]string{store + "/.receipt." + filepath.Base(staging): receiptFile}
	order := []string{store + "/.receipt." + filepath.Base(staging)}
	defer func() {
		for path := range pending {
			os.Remove(path)
		}
	}()
	if err := writeJSON(order[0], r); err != nil {
		return refuse("REFUSED_REUSE_RECEIPT", "the receipt could not be written in %s; nothing was installed", store)
	}
	if m != nil {
		file := p.baselineFile()
		draft := store + "/baselines/.baseline." + filepath.Base(staging)
		pending[draft+".manifest"], pending[draft] = file+".manifest", file+".json"
		order = append(order, draft+".manifest", draft)
		record := baseline{p.source, p.lock, r.Integrity.Manifest, r.Integrity.Recorded, r.Integrity.Files}
		if errors.Join(os.WriteFile(draft+".manifest", m.text(), 0o600), writeJSON(draft, record)) != nil {
			return refuse("REFUSED_REUSE_RECEIPT", "the integrity baseline could not be written in %s/baselines; nothing was installed", store)
		}
	}
	if code := host.Stopped(p.ctx); code != 0 {
		return &refusal{code: code}
	}
	if err := p.publish(staging, c.dirs); err != nil {
		return err
	}
	for _, path := range order {
		if os.Rename(path, pending[path]) != nil {
			return refuse("REFUSED_REUSE_RECEIPT", "%s/ is installed in %s, but its receipt or baseline could not be finalized in %s; remove %s/%s and retry after fixing the store", p.tree, p.target, store, p.target, p.tree)
		}
	}

	if len(p.overrides) == 0 && known.Is(projectlane.FindTree(state, p.source, p.tree)) {
		_ = known.Copied(state, p.target) // without a record the next install puts the tree down again
	}

	decision := "REUSED_EXISTING"
	if len(p.overrides) > 0 {
		decision += "_OPERATOR_OVERRIDE"
	}
	p.g.Log("reuse:"+p.ecosystem, p.target, decision, fmt.Sprintf("source=%s lock=%.12s packages=%d integrity=%s", p.source, p.lock, c.packages, r.Integrity.State))
	p.say("  integrity: %s (%d files, baseline of %s)", r.Integrity.State, r.Integrity.Files, r.Integrity.Recorded)
	if len(p.overrides) > 0 {
		p.say("  override:  accepted at the terminal: %s", strings.Join(p.overrides, "; "))
	}
	p.say("  receipt:   %s", receiptFile)
	p.say("  status:    %s", p.status())
	return nil
}

// stage copies the items. cp clones the blocks where the file system can, and
// keeps modes, times and the links between copied files.
func (p *project) stage(c contents, staging, staged string) error {
	for _, dir := range c.dirs {
		if err := os.MkdirAll(staging+"/"+dir, 0o755); err != nil {
			return err
		}
	}
	if len(c.items) == 0 {
		return nil
	}
	cp := p.g.Host.Command(p.ctx, "cp", append([]string{"-a", "--reflink=auto", "--parents", "--"}, append(c.items, staged+"/")...)...)
	cp.Dir = c.base
	if err := cp.Run(); err != nil {
		return err
	}
	// The directory of a cache is part of the package, and tools rely on it.
	// What a run left in it is not.
	for _, cache := range c.caches {
		entries, _ := os.ReadDir(staged + "/" + cache)
		for _, entry := range entries {
			if err := removeTree(staged + "/" + cache + "/" + entry.Name()); err != nil {
				return err
			}
		}
	}
	return nil
}

// integrity compares the copy with the baseline of its source, and returns the
// manifest to record when there is a new one. The first reuse is trusted. A
// tree that changed under the same lockfile is the operator's decision.
func (p *project) integrity(r *receipt, staged string, c contents) (*manifest, error) {
	m, err := readManifest(staged, c.items, c.caches)
	r.Integrity.Recorded = now()
	if err != nil {
		if err := p.gap("not every copied file could be read and hashed, so no baseline can be recorded or matched"); err != nil {
			return nil, err
		}
		p.overrides = append(p.overrides, "files could not all be hashed")
		r.Integrity.State = "unverified-by-operator"
		return nil, nil
	}
	r.Integrity.Manifest, r.Integrity.Files = m.sum(), len(m.lines)
	state, recorded, lines := compare(p.baselineFile(), m, p.lock, c.caches)
	problem, override := "", ""
	switch state {
	case matched:
		r.Integrity.State, r.Integrity.Recorded = "baseline-matched", recorded.Recorded
		return nil, nil
	case newLock:
		r.Integrity.State = "baseline-re-recorded-new-lockfile"
		return &m, nil
	case corrupt:
		problem = "the integrity baseline recorded for " + p.source + " is unreadable"
		override = "baseline unreadable"
	case changed:
		files := differences(m, lines)
		problem = fmt.Sprintf("the installed tree in %s changed since its baseline of %s (%s)", p.source, recorded.Recorded, files)
		override = "changed since baseline: " + files
	default:
		r.Integrity.State = "baseline-recorded"
		return &m, nil
	}
	if err := p.gap(problem); err != nil {
		return nil, err
	}
	p.overrides = append(p.overrides, override)
	r.Integrity.State = "baseline-re-recorded-by-operator"
	return &m, nil
}

// publish renames the trees into place. A rename replaces an empty directory
// and nothing else. All are looked at first, so that a refusal leaves the
// target as it was, and each again at its turn.
func (p *project) publish(staging string, dirs []string) error {
	const appeared = "%s/%s appeared while copying and reuse never overwrites; "
	for _, dir := range dirs {
		if !free(p.target + "/" + dir) {
			return refuse("REFUSED_REUSE_TARGET_EXISTS", appeared+"nothing was installed", p.target, dir)
		}
	}
	done := "nothing"
	for i, dir := range dirs {
		if !free(p.target+"/"+dir) || os.Rename(staging+"/"+dir, p.target+"/"+dir) != nil {
			return refuse("REFUSED_REUSE_TARGET_EXISTS", appeared+"%s was installed before it and has no receipt (remove it, then retry)", p.target, dir, done)
		}
		done = strings.Join(dirs[:i+1], ", ")
	}
	// The state of Yarn is a help and not a dependency: one that is there stays.
	if state := staging + "/" + yarnState; isFile(state) && !exists(p.target+"/"+yarnState) {
		os.MkdirAll(p.target+"/.yarn", 0o755)
		os.Rename(state, p.target+"/"+yarnState)
	}
	return nil
}

// removeTree also removes directories a package made read-only.
func removeTree(path string) error {
	if err := os.RemoveAll(path); err == nil {
		return nil
	}
	filepath.WalkDir(path, func(path string, entry os.DirEntry, err error) error {
		if entry != nil && entry.IsDir() {
			os.Chmod(path, 0o700)
		}
		return nil
	})
	return os.RemoveAll(path)
}
