//go:build linux

package lane

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// OperatorsOwn reports whether a directory that the caller names, with
// XDG_CONFIG_HOME for one, is the operator's: in the home of the record, and
// not in the project.
func OperatorsOwn(g *gate.Gate, dir, project string) bool {
	home := Physical(g.Host.Roots.Home)
	return home != "" && Inside(dir, home) && Physical(dir) != "" && !Inside(dir, project)
}

// Program finds the program that a name is for the caller in this project. A
// version manager's shim is asked once, and its answer must lie among the
// manager's own installations. why says what is wrong with the one there is:
// no program of the project is taken. Both are empty when there is none.
func Program(g *gate.Gate, child func(*exec.Cmd, time.Duration) int, name, project string) (path, why string) {
	path, shim, err := g.Lookup(name)
	if err != nil {
		return "", ""
	}
	if !filepath.IsAbs(path) || Inside(path, project) {
		return "", "a " + name + " that PATH finds in the project or through a relative entry"
	}
	if !shim {
		return path, ""
	}
	installs, err := filepath.EvalSymlinks(filepath.Join(filepath.Dir(path), "../installs"))
	if err != nil || filepath.Base(filepath.Dir(path)) != "shims" {
		return "", "a version manager's shim whose installation directory cannot be established"
	}
	manager, found, refusal := g.FindManager()
	if refusal != nil {
		return "", refusal.Reason
	}
	if !found {
		return "", ""
	}
	cmd := g.Host.AsCaller(context.Background(), manager, "which", name)
	var answer bytes.Buffer
	cmd.Dir, cmd.Stdout = project, &answer
	if child(cmd, time.Minute) != 0 {
		return "", ""
	}
	path = strings.TrimRight(answer.String(), "\n")
	real, err := filepath.EvalSymlinks(path)
	if err != nil || !filepath.IsAbs(path) || !host.Executable(path) {
		return "", ""
	}
	if !strings.HasPrefix(real, installs+"/") {
		return "", "a version manager's " + name + " answer outside the manager's installation directory"
	}
	return path, ""
}
