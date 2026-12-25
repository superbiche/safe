//go:build linux

package uv

import (
	"debug/elf"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
)

// The interpreter that a uv gets before the judgement is safe's own program
// under the name python. uv asks an interpreter what it is in Python's isolated
// mode (-I): the program has the real one answer that, with an empty
// environment. Anything else is a build, and ends there. Python is not even
// started for one, because it reads its environment before any code of the lane
// could stop it, and a setting of the project (extra-build-variables) writes
// that environment.

// stillSaid is what a build ends with that plan stopped.
const stillSaid = "safe: nothing is built before the plan is judged"

// stillName is the file beside that interpreter that names the real one.
const stillName = "safe-python"

// stopBuilds makes the interpreter for plan, in an environment without a
// package. A uv that asks it in another way gets no answer, and no plan is
// made.
func (c *command) stopBuilds(r *lane.Run) *lane.Stop {
	if c.rt.still != "" {
		return nil
	}
	tree := r.Scratch + "/still"
	said, _, code := c.rt.start("/", nil, "venv", "--quiet", "--no-project", "--python", c.rt.python, "--", tree)
	if code != 0 {
		return failed(r, "uv cannot make an environment with "+c.rt.python, said, code, "fix the cause uv printed and retry")
	}
	program := r.Gate.Host.Exe
	if !static(program) {
		return lane.Broken("safe's own program needs a loader, which a project could have start something else", "rerun install.sh")
	}
	if err := still(program, c.rt.python, tree+"/bin"); err != nil {
		return lane.Broken("cannot prepare lane storage", "fix temporary storage and retry")
	}
	c.rt.still = tree + "/bin/python"
	return nil
}

// static reports whether a program starts without a loader: that one would read
// the environment too (LD_PRELOAD).
func static(program string) bool {
	file, err := elf.Open(program)
	if err != nil {
		return false
	}
	defer file.Close()
	return !slices.ContainsFunc(file.Progs, func(p *elf.Prog) bool { return p.Type == elf.PT_INTERP })
}

// still puts safe's program in the place of an environment's interpreter. It is
// a file of its own and no link: Python takes what a link leads to for the
// interpreter that the environment was made with.
func still(program, python, bin string) error {
	if err := os.WriteFile(bin+"/"+stillName, []byte(python), 0o600); err != nil {
		return err
	}
	if err := os.Remove(bin + "/python"); err != nil {
		return err
	}
	if os.Link(program, bin+"/python") == nil {
		return nil
	}
	raw, err := os.ReadFile(program)
	if err != nil {
		return err
	}
	return os.WriteFile(bin+"/python", raw, 0o700)
}

// Still is that interpreter. ours is false for a program that was not started
// as one.
func Still(argv []string) (code int, ours bool) {
	if !strings.HasPrefix(filepath.Base(argv[0]), "python") {
		return 0, false
	}
	self, err := os.Executable()
	if err != nil {
		return 0, false
	}
	python, err := os.ReadFile(filepath.Dir(self) + "/" + stillName)
	if err != nil {
		return 0, false
	}
	if len(argv) < 2 || argv[1] != "-I" {
		fmt.Fprintln(os.Stderr, stillSaid)
		return host.Policy, true
	}
	// By its name Python knows the environment it is in.
	err = syscall.Exec(string(python), append([]string{self}, argv[1:]...), []string{})
	fmt.Fprintln(os.Stderr, "safe: "+string(python)+" cannot be started:", err)
	return host.Policy, true
}
