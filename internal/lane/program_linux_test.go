package lane

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
)

// A shim of the version manager is asked for the program behind it, wherever
// the shim is but in the project.
func TestAShimOfTheProjectIsNotFollowed(t *testing.T) {
	r, _ := newRun(t, tool{})
	home := filepath.Dir(r.Project)
	child := func(cmd *exec.Cmd, _ time.Duration) int {
		if cmd.Run() != nil {
			return 1
		}
		return 0
	}
	install := func(dir string) (real string) {
		real = dir + "/installs/uv/1/uv"
		write(t, real, "#!/bin/sh\n")
		write(t, dir+"/shims/uv", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n")
		write(t, home+"/bin/mise", "#!/bin/sh\necho "+real+"\n")
		for _, name := range []string{real, dir + "/shims/uv", home + "/bin/mise"} {
			if err := os.Chmod(name, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		r.Gate.Host.Caller = callerenv.Capture([]string{"PATH=" + dir + "/shims:" + home + "/bin"})
		return real
	}
	real := install(home + "/manager")
	if path, why := Program(r.Gate, child, "uv", r.Project); path != real || why != "" {
		t.Errorf("the manager's own: %q, %q", path, why)
	}
	install(r.Project)
	if path, why := Program(r.Gate, child, "uv", r.Project); path != "" || !strings.Contains(why, "PATH finds in the project") {
		t.Errorf("the project's: %q, %q", path, why)
	}
}
