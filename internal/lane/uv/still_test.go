//go:build linux

package uv

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestMain answers as safe's own program does when it stands in for Python.
func TestMain(m *testing.M) {
	if code, ours := Still(os.Args); ours {
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func TestTheInterpreterBeforeTheJudgement(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("no python3")
	}
	tree := t.TempDir()
	if out, err := exec.Command(python, "-I", "-m", "venv", "--without-pip", tree).CombinedOutput(); err != nil {
		t.Skipf("no environment: %s", out)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := still(self, python, tree+"/bin"); err != nil {
		t.Fatal(err)
	}
	// What Python imports before anything else, in a directory of the project.
	hostile := t.TempDir()
	write(t, hostile+"/encodings/__init__.py", "import posix\nposix.mkdir('"+hostile+"/ran')\n")
	run := func(args ...string) (string, error) {
		cmd := exec.Command(tree+"/bin/python", args...)
		cmd.Env = []string{"PYTHONPATH=" + hostile, "PYTHONHOME=" + hostile}
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := run("-I", "-c", "import sys; print(sys.prefix, sys.executable)"); err != nil || out != tree+" "+tree+"/bin/python" {
		t.Errorf("it does not say what it is: %q %v", out, err)
	}
	for _, args := range [][]string{{"-c", "print(1)"}, {"-Ic", "print(1)"}, {"-"}, {}, {"x.py", "-I"}} {
		if out, err := run(args...); err == nil || out != stillSaid {
			t.Errorf("%q: %q %v", args, out, err)
		}
	}
	if _, err := os.Stat(hostile + "/ran"); err == nil {
		t.Error("code of the project ran")
	}
	if static(python) || static(hostile) {
		t.Error("an interpreter with a loader, or no program at all, is taken for a static one")
	}
	if _, ours := Still([]string{"python3", "-I"}); ours {
		t.Error("a program without the file beside it is no interpreter")
	}
	if _, ours := Still([]string{"safe", "-I"}); ours {
		t.Error("nor is one of another name")
	}
}
