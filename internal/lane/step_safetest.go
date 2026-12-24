//go:build linux && safetest

package lane

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/seam"
)

// kinds are the names the suites know the steps by.
var kinds = map[string]string{"bind": "CORE_BIND_ARGS", "baseline": "CORE_BASELINE", "releases": "RELEASES_REQUEST", "scripts": "CORE_SCRIPTS_ARGS"}

// step writes what a step was given to the file lane_log, and the lane's
// process to lane_pid, then does what lane_at.<step> says: sleep:<seconds>,
// signal, edit-lock, or run:<program> for a change somebody else makes at that
// moment.
func (r *Run) step(name string, given ...string) {
	if path, ok := seam.Value("lane_log"); ok && kinds[name] != "" {
		for i, value := range given {
			if quoted := strconv.Quote(value); quoted != `"`+value+`"` {
				given[i] = "$'" + quoted[1:len(quoted)-1] + "'"
			}
		}
		appendTo(path, strings.Join(append([]string{kinds[name]}, given...), "\t")+"\n")
	}
	if path, ok := seam.Value("lane_pid"); ok && name == "scratch" {
		os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)
	}
	action, _ := seam.Value("lane_at." + name)
	switch what, with, _ := strings.Cut(action, ":"); what {
	case "sleep":
		n, _ := strconv.Atoi(with)
		time.Sleep(time.Duration(n) * time.Second)
	case "signal":
		// "signal", or "signal:INT".
		syscall.Kill(os.Getpid(), map[string]syscall.Signal{"INT": syscall.SIGINT, "HUP": syscall.SIGHUP, "": syscall.SIGTERM, "TERM": syscall.SIGTERM}[with])
		<-r.ctx.Done()
	case "run":
		if err := exec.Command(with).Run(); err != nil {
			panic(err)
		}
	case "edit-lock":
		appendTo(r.Project+"/"+r.Manager.Lockfile(), " ")
	}
}

// bindWords are the parts of a publication's request the suites look at.
func bindWords(request projectlane.BindRequest, lockOnly bool) (words []string) {
	if lockOnly {
		return []string{"--files-only"}
	}
	words = append(words, "--project", request.Project, "--os", request.Selection.OS, "--cpu", request.Selection.CPU, "--libc", request.Selection.Libc)
	return append(append(words, "--"), request.Argv...)
}

func appendTo(path, text string) {
	if file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0); err == nil {
		file.WriteString(text)
		file.Close()
	}
}
