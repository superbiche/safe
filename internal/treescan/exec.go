package treescan

import (
	"bytes"
	"iter"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/host"
)

// output runs a tool to its end, without this program's stdin.
func output(cmd *exec.Cmd) (out, stderr []byte, code int) {
	var stdout, errors bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &errors
	err := runGroup(cmd)
	if err != nil && errors.Len() == 0 {
		errors.WriteString(err.Error())
	}
	return stdout.Bytes(), errors.Bytes(), host.ExitCode(err)
}

// runGroup runs a command in a process group of its own, so that a
// cancellation reaches the processes it started too: they are first asked to
// end, then ended.
func runGroup(cmd *exec.Cmd) error {
	if cmd.Cancel != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			group := -cmd.Process.Pid
			err := syscall.Kill(group, syscall.SIGTERM)
			time.Sleep(200 * time.Millisecond)
			_ = syscall.Kill(group, syscall.SIGKILL)
			return err
		}
	}
	cmd.WaitDelay = 2 * time.Second
	return cmd.Run()
}

// extract is a short part of a tool's diagnostics, on one line.
func extract(text []byte, limit int) string {
	line := strings.Join(strings.Fields(string(text)), " ")
	if len(line) > limit {
		line = strings.ToValidUTF8(line[:limit], "")
	}
	return line
}

func lines(text []byte) iter.Seq[string] {
	return func(yield func(string) bool) {
		for line := range strings.Lines(string(text)) {
			if line = strings.TrimSpace(line); line != "" && !yield(line) {
				return
			}
		}
	}
}
