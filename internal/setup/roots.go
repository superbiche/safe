package setup

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// The variables that named a root once. One that is set to another place than
// the root chosen here is refused, so that its owner learns that it does
// nothing now.
var rootVariables = []struct{ name, key, below string }{
	{"SAFE_BIN_DIR", "bin", ""}, {"SAFE_CONFIG_DIR", "config", ""}, {"SAFE_DATA_DIR", "data", ""},
	{"SAFE_RUN_CONFIG_DIR", "config", "/run"}, {"SAFE_RUN_DATA_DIR", "data", "/run"},
	{"SAFE_AUDIT_CONFIG_DIR", "config", "/audit"}, {"SAFE_AUDIT_DATA_DIR", "data", "/audit"},
	{"SAFE_ZSH_COMPLETION_DIR", "completions", ""}, {"SAFE_ZSHRC", "zshrc", ""},
}

// chooseRoots decides where safe is. The arguments decide, then for an
// uninstall the record of the installation, then the defaults of the passwd
// home. The environment decides nothing. The roots of an installation that is
// there only change at the operator's terminal.
func (s *session) chooseRoots(installing bool) error {
	given := s.opt.given
	s.passwd = host.PasswdHome()
	if !filepath.IsAbs(s.passwd) {
		return refuse("the passwd home of this user cannot be read")
	}
	if home := s.h.Caller.Get("HOME"); given["home"] == "" && home != "" && !roots.Same(home, s.passwd) {
		return refuse("HOME is %s, not the passwd home %s, and --home-dir names no home: HOME decides nothing here; give --home-dir (and the other roots) as arguments", home, s.passwd)
	}
	home := s.passwd
	if given["home"] != "" {
		home = given["home"]
	}
	chosen := roots.Defaults(home)
	if given["bin"] != "" {
		chosen.Bin = given["bin"]
	}
	file := chosen.Bin + "/safe-roots"
	recorded, err := roots.Read(file)
	known, broken := err == nil, err != nil && exists(file)

	if !installing && broken && len(given) < len(roots.Keys) {
		return refuse("the roots record %s is there and cannot be read, so the roots of this installation are unknown and nothing is guessed; nothing was removed. Give every root as an argument: --home-dir, --bin-dir, --config-dir, --data-dir, --completions-dir, --cache-dir and --zshrc", file)
	}
	if !installing && known {
		bin := chosen.Bin
		chosen, chosen.Bin = recorded, bin
	}
	for key, path := range given {
		chosen.Set(key, path)
	}
	for _, key := range roots.Keys {
		chosen.Set(key, filepath.Clean(chosen.Get(key)))
	}
	// Earlier releases put a zsh completion in the zsh directory of the home,
	// and the updater of such a release names that directory.
	if installing && roots.Same(chosen.Completions, home+"/"+roots.ZshCompletions) {
		chosen.Completions = roots.Defaults(home).Completions
	}
	s.roots = chosen

	if err := s.checkVariables(); err != nil {
		return err
	}
	if installing || s.opt.wipe {
		if err := s.checkOwnRoots(); err != nil {
			return err
		}
	}
	switch {
	case broken && !installing:
	case broken:
		return s.confirmRoots("the record "+file+" is there and cannot be read: the roots of that installation are unknown", describe(chosen))
	case known:
		for _, key := range roots.Keys {
			moved := key == "completions" && roots.Same(recorded.Completions, recorded.Home+"/"+roots.ZshCompletions) &&
				roots.Same(chosen.Completions, roots.Defaults(recorded.Home).Completions)
			if !moved && !roots.Same(chosen.Get(key), recorded.Get(key)) {
				return s.confirmRoots(describe(recorded), describe(chosen))
			}
		}
	case exists(chosen.Bin+"/safe") && len(chosen.Differing(s.passwd)) > 0:
		return s.confirmRoots("the defaults of the passwd home "+s.passwd+" (a dispatcher with no record is installed in "+chosen.Bin+")", describe(chosen))
	}
	return nil
}

func (s *session) checkVariables() error {
	for _, v := range rootVariables {
		value, want := s.h.Caller.Get(v.name), s.roots.Get(v.key)+v.below
		if value != "" && !roots.Same(value, want) {
			return refuse("%s=%s is set and differs from the root chosen here (%s); the environment names no root: give --bin-dir, --config-dir, --data-dir, --completions-dir, --zshrc, --home-dir as arguments, or unset %s", v.name, value, want, v.name)
		}
	}
	const skills = "SAFE_AGENT_SKILL_DIRS"
	if value := s.h.Caller.Get(skills); value != "" && !slices.EqualFunc(strings.Split(value, ":"), s.skillDirs(), roots.Same) {
		return refuse("%s=%s is set and differs from the skill directories chosen here (%s); the environment names no root: give --agent-skill-dir as arguments, or unset %s", skills, value, strings.Join(s.skillDirs(), " "), skills)
	}
	return nil
}

// checkOwnRoots refuses a root that is removed with everything in it and that
// holds something else. Someone reads --config-dir as "the .config directory".
func (s *session) checkOwnRoots() error {
	const removed = "--purge and --all remove it with everything in it"
	r := s.roots
	for _, key := range []string{"config", "data", "cache"} {
		dir := r.Get(key)
		if roots.Same(dir, "/") || roots.Within(r.Home, dir) {
			return refuse("the %s root %s is not a directory of safe's own (it is /, the home or an ancestor of the home): %s; name a directory made for safe, such as %s/.config/safe", key, dir, removed, r.Home)
		}
		for _, other := range []string{"bin", "completions", "zshrc", "config", "data", "cache"} {
			path := r.Get(other)
			if other == "zshrc" {
				path = filepath.Dir(path)
			}
			if other != key && roots.Within(path, dir) {
				return refuse("the %s root %s is not a directory of safe's own (it is or contains the %s root %s): %s; give each root a directory of its own", key, dir, other, path, removed)
			}
		}
	}
	return nil
}

func describe(r roots.Roots) string {
	var list []string
	for _, key := range roots.Keys {
		list = append(list, key+"="+r.Get(key))
	}
	return strings.Join(list, " ")
}

func (s *session) confirmRoots(before, after string) error {
	if s.opt.printRecord {
		s.h.Errorf("safe: note: installing these roots over this installation (%s -> %s) would need the typed confirmation at an operator terminal", before, after)
		return nil
	}
	if s.h.OperatorTerminal() {
		s.h.Printf("safe: the roots of this installation would change\n  old: %s\n  new: %s\nNothing is moved or copied: the stores stay where they are. ", before, after)
	}
	return s.typed("change roots", "the roots differ from this installation's ("+before+" -> "+after+"); nothing was moved. Re-run at your terminal to confirm the change", "nothing was changed")
}

// typed asks the operator for some words. unattended is the refusal where
// nobody can be asked.
func (s *session) typed(words, unattended, kept string) error {
	if !s.h.OperatorTerminal() {
		return &failure{host.Operator, "refused: " + unattended}
	}
	s.h.Printf("Type \"%s\" to proceed: ", words)
	if line, _ := s.h.Answer(); line != words {
		return &failure{host.Operator, "refused: not confirmed; " + kept}
	}
	return nil
}

// confirmWipe lists the roots that are removed with everything in them, when
// one is not a default of the home of the record.
func (s *session) confirmWipe() error {
	r, usual := s.roots, roots.Defaults(s.roots.Home)
	if !s.opt.wipe || roots.Same(r.Config, usual.Config) && roots.Same(r.Data, usual.Data) && roots.Same(r.Cache, usual.Cache) {
		return nil
	}
	if s.h.OperatorTerminal() {
		s.h.Printf("safe: these directories would be removed, and everything in them:\n  %s\n  %s\n  %s\n", r.Config, r.Data, r.Cache)
	}
	return s.typed("remove roots", "these directories would be removed recursively, and they are not the defaults of "+r.Home+" ("+r.Config+" "+r.Data+" "+r.Cache+"); nothing was removed. Re-run at your terminal to confirm", "nothing was removed")
}

// userHome reports whether the roots are in the home the service manager of
// this user works in.
func (s *session) userHome() bool { return roots.Same(s.roots.Home, s.passwd) }

func (s *session) skillDirs() []string {
	if len(s.opt.skillDirs) > 0 {
		return s.opt.skillDirs
	}
	return []string{s.roots.Home + "/.claude/skills", s.roots.Home + "/.codex/skills"}
}

// miseShims is the directory of the links mise makes for the tools it manages.
func (s *session) miseShims() string {
	if dir := s.h.Caller.Get("MISE_DATA_DIR"); filepath.IsAbs(dir) {
		return dir + "/shims"
	}
	return s.roots.Home + "/.local/share/mise/shims"
}

// closeRoots takes the write permission of group and others off directories of
// safe. A release before 2.0.0 made them under the umask of the caller's shell,
// and the reports of the project lane are not written below a directory that
// somebody else can write in. What a link leads to is not safe's.
func (s *session) closeRoots() {
	r := s.roots
	dirs := []string{r.Config, r.Data, r.Cache}
	if info, err := os.Lstat(r.Config); err == nil && info.IsDir() {
		dirs = append(dirs, r.Config+"/run")
	}
	for _, name := range dirs {
		if err := closeDir(name); err == nil {
			s.info("%s could be written by its group or by others; now only you can", name)
		} else if err != errClosed {
			s.warn("%s can be written by other users, and safe cannot change that: %v", name, err)
		}
	}
}

var errClosed = errors.New("nothing to change")

// closeDir changes the directory it opened, never one put in its place.
func closeDir(name string) error {
	dir, err := os.OpenFile(name, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return errClosed // none, or a link
	}
	defer dir.Close()
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm()&0o022 == 0 {
		return errClosed
	}
	return dir.Chmod(info.Mode() &^ 0o022)
}

func ensureDirs(dirs ...string) error {
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fail("cannot create %s: %v", dir, err)
		}
	}
	return nil
}
