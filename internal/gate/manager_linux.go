package gate

import (
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/superbiche/safe/internal/host"
)

// managerPath is the path a shim is started through. mise takes a program
// path that ends in "mise" as a call of its own command line, whatever argv[0]
// says, so it is started through a descriptor. A script keeps its path for its
// interpreter. file is nil when no descriptor has to stay open.
func managerPath(path string) (string, *os.File, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	magic := make([]byte, 2)
	if _, err := io.ReadFull(file, magic); err == nil && string(magic) == "#!" {
		file.Close()
		return path, nil, nil
	}
	want, err := file.Stat()
	if err != nil {
		file.Close()
		return "", nil, err
	}
	// A shim that starts a shim hands its descriptor on: use it again, or each
	// level would leave one more open.
	entries, _ := os.ReadDir("/proc/self/fd")
	for _, entry := range entries {
		n, err := strconv.Atoi(entry.Name())
		if err != nil || n <= 2 || n == int(file.Fd()) {
			continue
		}
		through := "/proc/self/fd/" + entry.Name()
		if held, err := os.Stat(through); err == nil && os.SameFile(want, held) && !closesOnExec(n) {
			file.Close()
			return through, nil, nil
		}
	}
	through := "/proc/self/fd/" + strconv.Itoa(int(file.Fd()))
	if held, err := os.Stat(through); err != nil || !os.SameFile(want, held) {
		file.Close()
		return "", nil, os.ErrInvalid
	}
	return through, file, nil
}

func closesOnExec(fd int) bool {
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	return errno != 0 || flags&syscall.FD_CLOEXEC != 0
}

// keepInput reads standard input and puts it back, for the tool to read from
// its start. What an operator types is left alone.
func (g *Gate) keepInput() ([]byte, error) {
	in := g.Host.Stdin
	if in == nil || host.IsTerminal(in) {
		return nil, nil
	}
	kept, err := g.Host.CreateTemp("input")
	if err != nil {
		return nil, err
	}
	defer kept.Close()
	os.Remove(kept.Name())
	text, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	if _, err := kept.Write(text); err != nil {
		return nil, err
	}
	if _, err := kept.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return text, syscall.Dup3(int(kept.Fd()), int(in.Fd()), 0)
}

// keepOnExec lets the program that replaces this one inherit the descriptor.
func keepOnExec(file *os.File) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, file.Fd(), syscall.F_SETFD, 0); errno != 0 {
		return errno
	}
	return nil
}
