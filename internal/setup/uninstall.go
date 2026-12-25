package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/wrapper"
	"github.com/superbiche/safe/share"
)

func (s *session) uninstall() error {
	if err := s.chooseRoots(false); err != nil {
		return err
	}
	if err := s.confirmWipe(); err != nil {
		return err
	}
	r := s.roots
	s.removeTimers()
	// The links "safe run link" made in other directories are in the runner's
	// configuration.
	s.h.Dir = r.Bin
	if exists(r.Bin+"/safe-run") && s.h.Sibling(s.ctx, "safe-run", "unlink").Run() != nil {
		s.warn("safe run unlink failed; PATH may still contain linked runner shims")
	}
	s.removeRunners()
	s.releaseShims()
	s.removeWrappers()
	s.removePrevious()
	for _, name := range append([]string{"safe", "safe-run", "safe-audit", "safe-core", "safe-scanner.mjs", "safe-pipx-run"}, wrapper.Runners...) {
		if slices.Contains(wrapper.Runners, name) {
			name = "safe-" + name // an alias of the first releases
		}
		s.remove(r.Bin + "/" + name)
	}
	first, _, _ := strings.Cut(share.Completion(), "\n")
	if raw, err := os.ReadFile(r.Completions + "/safe"); err == nil && strings.HasPrefix(string(raw), first+"\n") {
		s.remove(r.Completions + "/safe")
	}
	s.removeSkills()
	if s.opt.wipe {
		s.removeTree(r.Config, r.Data, r.Cache)
		for _, name := range previousTrees {
			s.removeTree(r.Home + "/" + name)
		}
		s.info("removed config and data")
	}
	// The record goes last: until here, a program that still runs finds it.
	s.remove(r.Bin+"/safe-components", r.Bin+"/safe-roots")
	if len(s.left) > 0 {
		return fail("removed safe, except for: %s", strings.Join(s.left, "; "))
	}
	s.info("removed safe from %s", r.Bin)
	return nil
}

// removeRunners removes the links the installer made or adopted, as long as
// they still lead to safe-run.
func (s *session) removeRunners() {
	r := s.roots
	manifest := r.Config + "/runner-links"
	raw, _ := os.ReadFile(manifest) // none when no runner was linked
	var removed, restored []string
	for _, name := range wrapper.Runners {
		path := r.Bin + "/" + name
		ours := isLink(path) && sameFile(path, r.Bin+"/safe-run")
		if !ours {
			s.stranded(path)
			continue
		}
		if !strings.Contains("\n"+string(raw), "\n"+name+"\n") {
			continue
		}
		if s.giveBack(path) {
			restored = append(restored, name)
		}
		removed = append(removed, name)
	}
	s.remove(manifest)
	s.list("removed runner links", removed)
	s.list("restored displaced runners", restored)
}

func (s *session) removeWrappers() {
	var removed, restored []string
	for _, tool := range wrapper.Tools {
		path := s.roots.Bin + "/" + tool
		if wrapper.Marked(path, tool) != wrapper.Ours {
			s.stranded(path)
			continue
		}
		if s.giveBack(path) {
			restored = append(restored, tool)
		}
		removed = append(removed, tool)
	}
	s.list("removed gate wrappers", removed)
	s.list("restored displaced binaries", restored)
}

// giveBack removes what safe put at path. The program beside it, which the gate
// ran as the real one, takes its place in the same step. Safe moves only files
// aside: anything else of that name is not its own and stays.
func (s *session) giveBack(path string) (restored bool) {
	aside := path + ".original"
	if !isFile(aside) {
		s.remove(path)
		return false
	}
	if err := os.Rename(aside, path); err != nil {
		s.left = append(s.left, path+" (the real one is "+aside+", which could not be put back: "+err.Error()+")")
		return false
	}
	return true
}

// stranded names a tool that safe moved aside and does not put back, because
// what safe had put in its place is gone: the operator removed it, or the tool
// was installed again.
func (s *session) stranded(path string) {
	if slices.Contains(displaced, filepath.Base(path)) && isFile(path+".original") {
		s.warn("left %s.original in place: %s is no longer safe's, so the tool that safe had moved aside was not put back. Move it there yourself, or delete it if you do not need it", path, path)
	}
}

// releaseShims gives the shims of mise back to it before the wrapper they lead
// to goes: with it would go every tool mise manages, node and java too.
func (s *session) releaseShims() {
	target, dir := s.roots.Bin+"/mise", s.miseShims()
	entries, err := os.ReadDir(dir)
	if err != nil || wrapper.Marked(target, "mise") != wrapper.Ours {
		return
	}
	var bound []string
	foreign := 0
	for _, entry := range entries {
		if entry.Type()&os.ModeSymlink == 0 {
			foreign++
		} else if path := dir + "/" + entry.Name(); sameFile(path, target) {
			bound = append(bound, path)
		}
	}
	if len(bound) == 0 {
		return
	}
	real, why := s.realMise()
	if real == "" {
		// A shim that leads nowhere is one "mise reshim" from repaired. One that was
		// deleted is gone, and nothing says that it was there.
		s.warn("%s: %d mise shims in %s left as they are, still pointing at the wrapper that is being removed; run 'mise reshim' to rebuild them", why, len(bound), dir)
		return
	}
	moved := 0
	for _, path := range bound {
		if replaceLink(path, real) == nil {
			moved++
		} else {
			s.warn("could not re-point the mise shim %s at %s; run 'mise reshim' to rebuild it", path, real)
		}
	}
	s.info("mise shims in %s: %d re-pointed at %s, %d non-symlink left alone", dir, moved, real, foreign)
}
