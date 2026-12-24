package host

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
)

// MirrorCommand is the hidden command of the copying process.
const MirrorCommand = "stderr-mirror"

type mirror struct {
	original *os.File
	cmd      *exec.Cmd
}

// MirrorStderr copies what this process and its children write on stderr to
// the operator's terminal when a parent captured stderr, so that the findings
// a question is about reach the operator. The parent still receives the same
// stream. The copy is made by another process because this one is usually
// replaced by the delegate.
func (h *Host) MirrorStderr() {
	if h.mirrored != nil || IsTerminal(h.Stderr) || !h.OperatorTerminal() || h.parentMirrors() {
		return
	}
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		return
	}
	defer tty.Close()
	r, w, err := os.Pipe()
	if err != nil {
		return
	}
	defer r.Close()
	defer w.Close()
	fd := int(h.Stderr.Fd())
	saved, err := syscall.Dup(fd)
	if err != nil {
		return
	}
	syscall.CloseOnExec(saved)
	original := os.NewFile(uintptr(saved), "stderr")
	cmd := exec.Command(h.Exe, MirrorCommand)
	cmd.Args[0] = "safe-core"
	cmd.Env = []string{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r, tty, original
	ready, started, err := os.Pipe()
	if err != nil {
		original.Close()
		return
	}
	defer ready.Close()
	cmd.ExtraFiles = []*os.File{started}
	err = cmd.Start()
	started.Close()
	if err != nil {
		original.Close()
		return
	}
	// The copy must survive the signals that end this process, so it closes
	// this pipe once it ignores them.
	ready.Read(make([]byte, 1))
	if syscall.Dup3(int(w.Fd()), fd, 0) != nil {
		original.Close()
		return
	}
	h.mirrored = &mirror{original: original, cmd: cmd}
}

// FinishMirror waits until the terminal has everything written so far. A
// program calls it before it exits, not before it is replaced.
func (h *Host) FinishMirror() {
	if h.mirrored == nil {
		return
	}
	m := h.mirrored
	h.mirrored = nil
	// The end of the pipe is what ends the copy: give stderr back first.
	if syscall.Dup3(int(m.original.Fd()), int(h.Stderr.Fd()), 0) == nil {
		m.cmd.Wait()
	}
	m.original.Close()
}

// parentMirrors reports whether stderr is already the pipe of a parent that
// is this same program. No variable says so, since an inherited one could
// silence the copy: the claim is read, and any doubt copies.
func (h *Host) parentMirrors() bool {
	mine, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", h.Stderr.Fd()))
	if err != nil || !strings.HasPrefix(mine, "pipe:") {
		return false
	}
	parent := fmt.Sprintf("/proc/%d", os.Getppid())
	theirs, err := os.Readlink(parent + "/fd/2")
	if err != nil || theirs != mine {
		return false
	}
	self, err1 := os.Stat("/proc/self/exe")
	other, err2 := os.Stat(parent + "/exe")
	return errors.Join(err1, err2) == nil && os.SameFile(self, other)
}

// Mirror is the copying process: stdin to stderr and to the terminal on
// stdout, until every writer has closed the pipe.
func Mirror() int {
	signal.Ignore(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGPIPE)
	syscall.Close(3)
	buffer := make([]byte, 32<<10)
	for {
		n, err := os.Stdin.Read(buffer)
		if n > 0 {
			// Either side can go away. The other still gets the text.
			os.Stderr.Write(buffer[:n])
			os.Stdout.Write(buffer[:n])
		}
		if err != nil {
			if err == io.EOF {
				return 0
			}
			return 1
		}
	}
}
