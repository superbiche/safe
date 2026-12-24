package setup

import (
	_ "embed"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/wrapper"
)

// displaced are the tools that install themselves at the very path their
// wrapper or link needs. They are moved to <name>.original, where the gate
// looks for them. Any other file safe did not write is left alone.
var displaced = []string{"uv", "uvx"}

// mise answers for every tool it manages: its shims are links to whatever mise
// is on PATH, and it knows the tool by the name it was started under. Its
// wrapper therefore sends the names safe gates to the gate, and hands any other
// to the real mise without safe: a fault of the gate must not take node or java
// down.
//
//go:embed mise-wrapper.sh
var miseWrapper string

// wrapperText is the shell file that stands for a tool. It names the dispatcher
// by its absolute path: a program called safe that comes first on PATH must not
// be the gate.
func wrapperText(bash, dispatcher, tool string) string {
	if tool != "mise" {
		return "#!" + bash + " -p\n" + wrapper.Marker(tool) + "\nexec " + quoted(dispatcher) + " gate " + tool + " -- \"$@\"\n"
	}
	gated := slices.DeleteFunc(slices.Clone(wrapper.Tools), func(name string) bool { return name == "mise" })
	return strings.NewReplacer("@BASH@", bash, "@DISPATCHER@", quoted(dispatcher),
		"@GATED@", strings.Join(gated, " "), "@RUNNERS@", strings.Join(wrapper.Runners, " ")).Replace(miseWrapper)
}

// outcome sorts names by what became of them. record, when it is set, notes
// where the tool that made room is.
type outcome struct {
	record                                           func(name, original string) error
	done, moved, kept, foreign, taken, failed, stuck []string
}

// place puts something of safe's at path. ours says that what is there is
// safe's already. put replaces the file at path whole or changes nothing. A
// tool that was moved aside and could not be recorded goes back: nothing would
// find it.
func (o *outcome) place(path string, ours bool, put func() error) {
	name := filepath.Base(path)
	aside := false
	if exists(path) && !ours {
		if !slices.Contains(displaced, name) || !isFile(path) {
			o.foreign = append(o.foreign, name)
			return
		}
		if err := setAside(path); errors.Is(err, fs.ErrExist) {
			// Of an earlier move whose wrapper an update of the tool wrote over, or
			// somebody else's: safe cannot tell which of the two is the real one.
			o.taken = append(o.taken, name)
			return
		} else if err != nil {
			o.failed = append(o.failed, name)
			return
		}
		aside = true
	}
	switch err := put(); {
	case err != nil:
		if aside {
			os.Remove(path + ".original")
		}
		o.failed = append(o.failed, name)
	case aside && o.record != nil && o.record(name, path+".original") != nil:
		if os.Rename(path+".original", path) != nil {
			o.stuck = append(o.stuck, name)
		}
		o.failed = append(o.failed, name)
	case aside:
		o.moved = append(o.moved, name)
	default:
		o.done = append(o.done, name)
	}
}

func (s *session) installWrappers(bash string) (failed []string) {
	bin := s.roots.Bin
	var o outcome
	for _, tool := range wrapper.Tools {
		path := bin + "/" + tool
		o.place(path, wrapper.Marked(path, tool) == wrapper.Ours, func() error {
			return replaceFile(path, 0o755, wrapperText(bash, bin+"/safe", tool))
		})
	}
	s.list("installed gate wrappers in "+bin, append(o.done, o.moved...))
	s.list("moved real binaries aside to <tool>.original and gated them", o.moved)
	s.warnList("found an existing <tool>.original, left it and the current binary untouched, so these stay ungated", o.taken)
	s.warnList("kept existing files that are not safe's, gating NOT active for (remove them and rerun to gate these tools)", o.foreign)
	return o.failed
}

// installRunners links the runners to safe-run, which knows the runner by the
// name it was started under. The list is kept, so that an uninstall removes
// the links made here and no other.
func (s *session) installRunners() (failed []string) {
	r := s.roots
	o := outcome{record: s.recordRunner}
	program, _ := filepath.EvalSymlinks(r.Bin + "/safe-run")
	for _, name := range wrapper.Runners {
		path := r.Bin + "/" + name
		if real, err := filepath.EvalSymlinks(path); isLink(path) && err == nil && real == program {
			o.kept = append(o.kept, name)
			continue
		}
		o.place(path, false, func() error { return replaceLink(path, r.Bin+"/safe-run") })
	}
	manifest := r.Config + "/runner-links"
	owned := slices.DeleteFunc(slices.Clone(wrapper.Runners), func(name string) bool {
		return !slices.Contains(slices.Concat(o.done, o.moved, o.kept), name)
	})
	if len(owned) == 0 {
		s.remove(manifest)
	} else if err := replaceFile(manifest, 0o644, strings.Join(owned, "\n")+"\n"); err != nil {
		s.warn("%v", err)
	}
	s.list("linked runners to safe-run in "+r.Bin, append(o.done, o.moved...))
	s.list("moved real runners aside to <runner>.original", o.moved)
	s.warnList("found an existing <runner>.original, left it and the current runner untouched, so these stay ungated", o.taken)
	s.warnList("could not put the real runner back, it is at <runner>.original", o.stuck)
	s.warnList("kept existing files that are not safe's, runner gating NOT active for (remove them and rerun; safe doctor reports what resolves)", o.foreign)
	return o.failed
}

// recordRunner writes the real runner where "safe run link" does.
func (s *session) recordRunner(name, path string) error {
	config := s.roots.Config + "/run"
	file := config + "/config.json"
	err := runconfig.Init(config, s.roots.Data+"/run")
	if err == nil {
		err = jsonfile.WithRegularLock(file, func() error { return runconfig.EditRunner(file, "save", name, path) })
	}
	if err != nil {
		s.warn("could not record the real %s in %s (%v), so safe run would not find it: %s is not linked and stays ungated", name, file, err, name)
	}
	return err
}

// bindShims points the shims of mise at its wrapper. A shim that leads to the
// real mise never passes the gate. Only links are changed: mise makes no other
// kind of file there.
func (s *session) bindShims() {
	target, dir := s.roots.Bin+"/mise", s.miseShims()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	if wrapper.Marked(target, "mise") != wrapper.Ours {
		s.info("left the mise shims in %s alone: %s is not a safe gate wrapper", dir, target)
		return
	}
	bound, moved, foreign := 0, 0, 0
	for _, entry := range entries {
		path := dir + "/" + entry.Name()
		switch {
		case entry.Type()&os.ModeSymlink == 0:
			foreign++
		case sameFile(path, target):
			bound++
		case replaceLink(path, target) == nil:
			moved++
		default:
			s.warn("could not re-point the mise shim %s at %s: the tool stays ungated through it", path, target)
		}
	}
	s.info("mise shims in %s: %d re-pointed at the gate wrapper, %d already bound, %d non-symlink left alone", dir, moved, bound, foreign)
}

func sameFile(a, b string) bool {
	first, err := os.Stat(a)
	if err != nil {
		return false
	}
	second, err := os.Stat(b)
	return err == nil && os.SameFile(first, second)
}

func (s *session) list(text string, names []string) {
	if len(names) > 0 {
		s.info("%s: %s", text, strings.Join(names, " "))
	}
}

func (s *session) warnList(text string, names []string) {
	if len(names) > 0 {
		s.warn("%s: %s", text, strings.Join(names, " "))
	}
}

// realMise finds the mise a shell would start, past safe's own wrapper.
// Nothing after a file that cannot be read is looked at, and nothing found
// through a relative entry is used: a shim would then lead to another file in
// each directory. why says so.
func (s *session) realMise() (path, why string) {
	for dir := range strings.SplitSeq(s.h.Caller.Get("PATH"), ":") {
		if dir == "" {
			dir = "."
		}
		candidate := strings.TrimSuffix(dir, "/") + "/mise"
		if !host.Executable(candidate) {
			continue
		}
		switch wrapper.Is(candidate) {
		case wrapper.Ours:
			continue
		case wrapper.Unreadable:
			return "", candidate + " could not be read, so safe cannot tell its own wrapper from the real mise; make it readable or take its directory out of PATH"
		}
		if !filepath.IsAbs(candidate) {
			return "", "a version manager found through a relative PATH entry (mise); put its directory on PATH as an absolute entry before any empty or relative one"
		}
		return candidate, ""
	}
	return "", "no non-wrapper mise on PATH"
}
