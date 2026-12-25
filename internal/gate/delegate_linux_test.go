//go:build linux

package gate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/wrapper"
)

const (
	wrapperText = "#!/bin/sh\n# safe-gate-wrapper v2 tool=npm\nexec safe gate npm \"$@\"\n"
	shimText    = "#!/bin/sh\n# safe-gate-wrapper v2 tool=mise\nexec safe gate mise \"$@\"\n"
	realText    = "#!/bin/sh\necho \"$0 $*\"\n"
)

func (m *machine) find(tool string, path ...string) (Delegate, string) {
	for i, dir := range path {
		if dir != "" && dir[0] != '.' {
			path[i] = m.root + "/" + dir
		}
	}
	d, refusal := newGate(m.root, "PATH="+strings.Join(path, ":")).FindDelegate(tool)
	if refusal != nil {
		return d, refusal.Line(tool)
	}
	d.Path = strings.TrimPrefix(d.Path, m.root+"/")
	return d, ""
}

func TestTheDelegateIsTheFirstProgramThatIsNotAWrapper(t *testing.T) {
	m := newMachine(t)
	m.program("wrap/npm", wrapperText)
	m.program("wrap/npm.original", realText)
	m.program("real/npm", realText)
	m.file("text/npm", "not a program")
	os.MkdirAll(m.root+"/dir/npm", 0o755)
	if d, line := m.find("npm", "text", "dir", "wrap", "real"); d.Path != "real/npm" || line != "" {
		t.Errorf("%+v %s", d, line)
	}
	// Every byte of an entry of PATH is part of its name, a line break too.
	m.program("real\n/npm", realText)
	if d, line := m.find("npm", "wrap", "real\n"); d.Path != "real\n/npm" || line != "" {
		t.Errorf("%+v %s", d, line)
	}
	// The program the installer moved aside is the last resort.
	if d, line := m.find("npm", "wrap"); d.Path != "wrap/npm.original" || line != "" {
		t.Errorf("%+v %s", d, line)
	}
	if _, line := m.find("pnpm", "wrap", "real"); line != "safe: gate: pnpm: command not found (no non-wrapper pnpm on PATH)" {
		t.Error(line)
	}
}

func TestAFileThatCannotBeReadIsNeitherUsedNorPassedOver(t *testing.T) {
	m := newMachine(t)
	read := readWrapper
	t.Cleanup(func() { readWrapper = read })
	readWrapper = func(path string) (wrapper.Header, error) {
		if strings.Contains(path, "closed") || strings.HasSuffix(path, ".original") {
			return wrapper.Header{}, os.ErrInvalid
		}
		return read(path)
	}
	m.program("wrap/npm", wrapperText)
	m.program("real/npm", realText)
	m.program("closed/npm", realText)
	if _, line := m.find("npm", "wrap", "closed", "real"); !strings.Contains(line, "could not be read") || !strings.Contains(line, "take its directory out of PATH") {
		t.Error(line)
	}
	m.program("wrap/npm.original", realText)
	if _, line := m.find("npm", "wrap"); !strings.Contains(line, "moved aside") || strings.Contains(line, "out of PATH") {
		t.Error(line)
	}
	if d, line := m.find("npm", "wrap", "real"); d.Path != "real/npm" {
		t.Errorf("%+v %s", d, line)
	}
}

func TestAShimStartsTheManagerUnderTheToolsName(t *testing.T) {
	m := newMachine(t)
	m.program("shims/npm", shimText)
	m.program("wrap/mise", strings.ReplaceAll(wrapperText, "tool=npm", "tool=mise"))
	if _, line := m.find("npm", "shims", "wrap"); !strings.Contains(line, "its delegate is a mise shim and no non-wrapper mise is on PATH") {
		t.Error(line)
	}
	m.program("real/mise", realText)
	d, line := m.find("npm", "shims", "wrap", "real")
	if d != (Delegate{"real/mise", "npm"}) || line != "" {
		t.Errorf("%+v %s", d, line)
	}
	// A manager the project could supply is refused.
	t.Chdir(m.root + "/real")
	if _, line := m.find("npm", "shims", "", "real"); !strings.Contains(line, "relative PATH entry") {
		t.Error(line)
	}
}

func TestAQuestionToTheManagerReachesItWhateverItIs(t *testing.T) {
	m := newMachine(t)
	// A binary must be started by a descriptor, under the tool's name; a
	// script keeps its path.
	raw, err := os.ReadFile("/usr/bin/cat")
	if err != nil {
		t.Skip(err)
	}
	m.program("binary/mise", string(raw))
	m.program("script/mise", realText)
	m.program("shims/npm", shimText)
	for dir, want := range map[string]string{"binary": "npm\x00/proc/self/cmdline\x00", "script": m.root + "/script/mise /proc/self/cmdline\n"} {
		g := newGate(m.root, "PATH="+m.root+"/shims:"+m.root+"/"+dir)
		d, refusal := g.FindDelegate("npm")
		if refusal != nil {
			t.Fatal(refusal.Line("npm"))
		}
		cmd, finish := g.DelegateCommand(context.Background(), d, "/proc/self/cmdline")
		out, err := cmd.Output()
		finish()
		if string(out) != want {
			t.Errorf("%s: %q %v", dir, out, err)
		}
	}
}

func TestADelegateIsReadFromTheDirectoryOfTheCommand(t *testing.T) {
	m := newMachine(t)
	m.program("project/tools/npm", realText)
	g := newGate(m.root, "PATH=tools").In(m.root+"/project", nil)
	if d, refusal := g.FindDelegate("npm"); refusal != nil || d.Path != "tools/npm" {
		t.Errorf("%+v %+v", d, refusal)
	}
}

func TestAShellWordShowsNoControlByte(t *testing.T) {
	for word, want := range map[string]string{
		"/usr/bin/npm": "/usr/bin/npm", "": "''", "a b": `a\ b`, "a\x1b[2Jb": `$'a\033[2Jb'`, "it's\n": `$'it\'s\n'`,
	} {
		if got := ShellWord(word); got != want {
			t.Errorf("%q: %s", word, got)
		}
	}
}

func TestAProjectProgramIsFoundFromThePhysicalDirectory(t *testing.T) {
	m := newMachine(t)
	m.program("repo/node_modules/.bin/tool", realText)
	os.MkdirAll(m.root+"/repo/pkg/sub", 0o755)
	os.Symlink(m.root+"/repo/pkg/sub", m.root+"/link")
	outside := m.program("node_modules/.bin/outside", realText)
	for dir, want := range map[string]bool{"repo/pkg/sub": true, "link": true, ".": false} {
		if g := newGate(m.root).In(filepath.Join(m.root, dir), nil); g.LocalBin("tool") != want {
			t.Errorf("from %s: %v", dir, !want)
		}
	}
	if !newGate(m.root).In(m.root+"/repo/pkg", nil).LocalBin("outside") {
		t.Error("not found above:", outside)
	}
}

// An empty entry of PATH is the current directory, wherever it is. A manager
// found there is a file of the project, so it is refused and never started.
func TestAManagerIsNeverTakenFromTheProject(t *testing.T) {
	m := newMachine(t)
	m.program("project/mise", realText)
	m.program("project/npm", realText)
	m.program("wrap/mise", shimText)
	m.program("wrap/npm", shimText)
	m.program("real/mise", realText)
	os.Mkdir(m.root+"/none", 0o755)
	t.Chdir(m.root + "/project")
	const relative = "relative PATH entry"
	for name, c := range map[string]struct{ path, refused, found string }{
		"last":                 {"R/wrap:R/none:", relative, ""},
		"last, after wrappers": {"R/wrap:", relative, ""},
		"first":                {":R/wrap:R/real", relative, ""},
		"between":              {"R/wrap:R/none::R/real", relative, ""},
		"a dot":                {"R/wrap:.:R/real", relative, ""},
		"after the real one":   {"R/wrap:R/real:", "", "/real/mise"},
		"none":                 {"R/wrap:R/none:R/real", "", "/real/mise"},
		"no manager":           {"R/wrap:R/none", "", ""},
	} {
		g := newGate(m.root, "PATH="+strings.ReplaceAll(c.path, "R", m.root))
		path, found, refusal := g.FindManager()
		if strings.TrimPrefix(path, m.root) != c.found || found != (c.found != "") {
			t.Errorf("%s: %q %t", name, path, found)
		}
		if (refusal != nil) != (c.refused != "") || refusal != nil && !strings.Contains(refusal.Line("npm"), c.refused) {
			t.Errorf("%s: %+v", name, refusal)
		}
	}
	// Any other tool is not found through an empty last entry, nor without PATH.
	for _, path := range []string{m.root + "/none:", ""} {
		if d, refusal := newGate(m.root, "PATH="+path).FindDelegate("npm"); refusal == nil {
			t.Errorf("%q: %+v", path, d)
		}
	}
}
