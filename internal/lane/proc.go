package lane

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// killTree ends a process and everything it started that is still its
// descendant. A process that asks at the terminal cannot be in a group of its
// own, so there is no group to signal.
func killTree(pid int) error {
	for _, below := range descendants(pid) {
		syscall.Kill(below, syscall.SIGKILL)
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

func descendants(pid int) (found []int) {
	for _, child := range children(pid) {
		found = append(append(found, child), descendants(child)...)
	}
	return found
}

func children(parent int) (found []int) {
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		stat, err := os.ReadFile("/proc/" + entry.Name() + "/stat")
		if err != nil {
			continue
		}
		// The name is in parentheses and can hold anything; the parent is the
		// second field after it.
		after := stat[bytes.LastIndexByte(stat, ')')+1:]
		if fields := bytes.Fields(after); len(fields) > 1 && string(fields[1]) == strconv.Itoa(parent) {
			found = append(found, pid)
		}
	}
	return found
}

// Limited is Child for a reading outside a command: safe doctor's. The reading
// is a process that doctor ends with its whole group, so what it starts stays
// in that group.
func Limited(cmd *exec.Cmd, limit time.Duration) int { return runLimited(cmd, limit, nil, false) }

// runLimited runs a command, in a process group of its own or not, until it
// ends, the limit passes or halt closes. What the command started ends with
// it, in whatever group it is.
func runLimited(cmd *exec.Cmd, limit time.Duration, halt <-chan struct{}, own bool) int {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = own
	// A process that left the group can hold the output open.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return host.ExitCode(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case err := <-ended:
		if errors.Is(err, exec.ErrWaitDelay) {
			err = nil
		}
		return host.ExitCode(err)
	case <-timer.C:
	case <-halt:
	}
	// Named before the first signal: a process whose parent has ended cannot
	// be found any more.
	started := descendants(cmd.Process.Pid)
	itself := cmd.Process.Pid
	if own {
		itself = -itself
	}
	end := func(sig syscall.Signal, pids ...int) {
		for _, pid := range append(pids, started...) {
			syscall.Kill(pid, sig)
		}
	}
	end(syscall.SIGTERM, itself)
	select {
	case <-ended:
		// Its number may be another process's now, its group's may not: what
		// it started can still be there.
		if own {
			end(syscall.SIGKILL, itself)
		} else {
			end(syscall.SIGKILL)
		}
		return gate.TimedOut
	case <-time.After(2 * time.Second):
	}
	end(syscall.SIGKILL, itself)
	<-ended
	return gate.TimedOut
}
