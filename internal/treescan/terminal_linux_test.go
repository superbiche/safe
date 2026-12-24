package treescan

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// At the operator's terminal, a scan that lacks a scanner asks whether to go
// on without it. The words after the directory of the machine are the command.
const atTerminal = "SAFE_TREESCAN_TEST_MACHINE"

func init() {
	dir := os.Getenv(atTerminal)
	if dir == "" {
		return
	}
	os.Exit(Scan(&host.Host{
		Name: "safe-audit", Dir: dir, Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Caller: callerenv.Capture(os.Environ()),
		Roots: roots.Roots{Home: dir + "/home", Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"},
	}, "repo-audit", os.Args[1:]))
}

func (m *machine) operator(t *testing.T, typed string, args ...string) (code int, screen string) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	var unlock, number int32
	for request, value := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			t.Fatal(errno)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	cmd := exec.Command(exe, args...)
	cmd.Env = []string{atTerminal + "=" + m.dir, "PATH=" + m.dir + "/caller:/usr/bin:/bin"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	err = cmd.Start()
	slave.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := master.WriteString(typed); err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(master) // it ends with an error when the program closes the terminal
	return host.ExitCode(cmd.Wait()), string(text)
}

func TestTheOperatorCanGoOnWithoutAScanner(t *testing.T) {
	m := newMachine(t)
	m.scanners(t)
	if err := os.Remove(m.h.Roots.Home + "/.local/bin/grype"); err != nil {
		t.Fatal(err)
	}
	project := m.project(t)
	for typed, want := range map[string]int{"y\n": 0, "n\n": 2, "\n": 2, "yes please\n": 2} {
		code, screen := m.operator(t, typed, project, "--deps-only", "--no-cache")
		if code != want {
			t.Errorf("%q: exit %d\n%s", typed, code, screen)
		}
		hasAll(t, "the screen", screen, "missing required scanners: grype", "[y/N]")
		if partial := strings.Contains(screen, "grype: skipped"); partial != (want == 0) {
			t.Errorf("%q: the report says that grype did not run: %v\n%s", typed, partial, screen)
		}
	}
}
