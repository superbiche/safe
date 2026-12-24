package host

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/superbiche/safe/internal/callerenv"
)

// The test binary plays the program under test when this is set.
const childVariable = "SAFE_HOST_TEST_CHILD"

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == MirrorCommand {
		os.Exit(Mirror())
	}
	if os.Getenv(childVariable) != "" {
		os.Exit(child(os.Getenv(childVariable)))
	}
	os.Exit(m.Run())
}

func child(mode string) int {
	h := &Host{Name: "safe", Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	h.Exe, _ = os.Executable()
	h.Caller = callerenv.Capture(os.Environ())
	h.MirrorStderr()
	fmt.Fprintln(os.Stderr, "finding of", mode)
	switch mode {
	case "nested":
		// The same program below: the copy must not be made twice.
		cmd := exec.Command(h.Exe)
		cmd.Env = append(h.Caller.ForDelegate(), childVariable+"=ask")
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		cmd.Run()
	case "unanswered":
		answerLimit = 50 * time.Millisecond
		_, err := h.Reply()
		fmt.Println("expired", err == ErrExpired, h.Confirm("again? "))
	case "stopped":
		ctx, release := Stoppable()
		time.AfterFunc(50*time.Millisecond, func() { syscall.Kill(os.Getpid(), syscall.SIGTERM) })
		_, waiting := h.Reply()
		_, after := h.Reply()
		fmt.Println(waiting == ErrExpired, after == ErrExpired, Stopped(ctx))
		release()
		fmt.Println(Stopped(context.Background()))
	case "renamed":
		h.ExecDelegateAs("npm", "/usr/bin/sh", "-c", "echo as $0 >&2; tr '\\0' ' ' </proc/$$/cmdline >&2")
	case "replaced":
		h.ExecDelegate("/usr/bin/sh", "-c", "echo delegate >&2")
	default:
		fmt.Println("answers", h.Confirm("first? "), h.Confirm("second? "))
	}
	h.FinishMirror()
	fmt.Fprintln(os.Stderr, "after the copy")
	return 0
}

func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	var unlock, number int32
	for _, call := range []struct {
		request uintptr
		value   *int32
	}{{syscall.TIOCSPTLCK, &unlock}, {syscall.TIOCGPTN, &number}} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), call.request, uintptr(unsafe.Pointer(call.value))); errno != 0 {
			t.Fatal(errno)
		}
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { master.Close(); slave.Close() })
	return master, slave
}

// runChild starts the test binary at a terminal of its own with stdout and
// stderr captured, and returns what the operator saw and what was captured.
func runChild(t *testing.T, mode, typed string, environ ...string) (screen, stdout, stderr string) {
	t.Helper()
	master, slave := openPTY(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	cmd := exec.Command(exe)
	cmd.Env = append([]string{childVariable + "=" + mode}, environ...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, &out, &errs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	if _, err := master.WriteString(typed); err != nil {
		t.Fatal(err)
	}
	seen := make(chan string, 1)
	go func() {
		var text strings.Builder
		for r := bufio.NewReader(master); ; {
			line, err := r.ReadString('\n')
			text.WriteString(line)
			if err != nil {
				seen <- strings.ReplaceAll(text.String(), "\r\n", "\n")
				return
			}
		}
	}()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%v: %s", err, errs.String())
	}
	select {
	case screen = <-seen:
	case <-time.After(10 * time.Second):
		t.Fatal("the terminal stayed open")
	}
	return screen, out.String(), errs.String()
}

func TestTheOperatorAnswersAtTheTerminalWithCapturedOutput(t *testing.T) {
	screen, stdout, stderr := runChild(t, "ask", "y\nno\n")
	if stdout != "answers true false\n" {
		t.Errorf("stdout = %q", stdout)
	}
	if stderr != "finding of ask\nafter the copy\n" {
		t.Errorf("captured stderr = %q", stderr)
	}
	for _, text := range []string{"finding of ask\n", "first? ", "second? "} {
		if strings.Count(screen, text) != 1 {
			t.Errorf("the terminal shows %q %d times: %q", text, strings.Count(screen, text), screen)
		}
	}
	if strings.Contains(screen, "after the copy") {
		t.Errorf("stderr was not given back: %q", screen)
	}
}

func TestANestedProgramDoesNotCopyTwice(t *testing.T) {
	screen, _, stderr := runChild(t, "nested", "y\ny\n")
	for _, text := range []string{"finding of nested\n", "finding of ask\n"} {
		if strings.Count(screen, text) != 1 || strings.Count(stderr, text) != 1 {
			t.Errorf("%q: terminal %q, captured %q", text, screen, stderr)
		}
	}
}

func TestTheCopyOutlivesTheProgramTheDelegateReplaces(t *testing.T) {
	screen, _, stderr := runChild(t, "replaced", "")
	if !strings.Contains(stderr, "delegate\n") || !strings.Contains(screen, "delegate\n") {
		t.Errorf("terminal %q, captured %q", screen, stderr)
	}
}

func TestAnAgentIsNeverTheOperator(t *testing.T) {
	screen, stdout, _ := runChild(t, "ask", "y\ny\n", "CLAUDECODE=1")
	if stdout != "answers false false\n" || strings.Contains(screen, "finding") || strings.Contains(screen, "first?") {
		t.Errorf("stdout %q, terminal %q", stdout, screen)
	}
}

func TestAQuestionNobodyAnswersEnds(t *testing.T) {
	if _, stdout, _ := runChild(t, "unanswered", ""); stdout != "expired true false\n" {
		t.Errorf("stdout %q", stdout)
	}
}

func TestTheDelegateCanRunUnderTheToolsName(t *testing.T) {
	if _, _, stderr := runChild(t, "renamed", ""); !strings.Contains(stderr, "npm -c ") {
		t.Errorf("stderr %q", stderr)
	}
}

func TestASignalEndsAQuestion(t *testing.T) {
	if _, stdout, _ := runChild(t, "stopped", ""); stdout != "true true 143\n0\n" {
		t.Errorf("stdout = %q", stdout)
	}
}
