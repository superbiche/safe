package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runhistory"
)

// The shell has already checked the plan and handled startup. Write log
// bytes directly to its saved output, separate from the receipt. A broken
// pipe on this descriptor is a write error, not a SIGPIPE exit on stdout.
func runAuditStream(args []string, fd int, receipt, stderr io.Writer) int {
	if len(args) != 2 || (args[0] != "0" && args[0] != "1") {
		return 2
	}
	// A missing descriptor can be reused during Go startup. The shell's
	// output must have survived exec and must be writable, even for an
	// empty log. Never take ownership of a runtime descriptor.
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if errno != 0 || flags&syscall.FD_CLOEXEC != 0 {
		return 3
	}
	mode, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFL, 0)
	if errno != 0 || mode&syscall.O_ACCMODE == syscall.O_RDONLY {
		return 3
	}
	// Do not leak the caller's output to the legacy date parser.
	syscall.CloseOnExec(fd)
	stream := os.NewFile(uintptr(fd), "runner audit output")
	r, err := loadRoots()
	if err != nil {
		stream.Close()
		fmt.Fprintln(stderr, err)
		return 3
	}
	opts := runcli.AuditOptions{Blocked: args[0] == "1", Since: args[1]}
	rc := nativeAudit(opts, r.Data+"/run/audit.log", stream, stderr)
	if err := stream.Close(); err != nil && rc == 0 {
		fmt.Fprintln(stderr, runError+"cannot finish writing runner audit output")
		rc = 1
	}
	return writeToolFields(receipt, []string{"run-audit/1", args[0], strconv.Itoa(rc)})
}

func nativeAudit(opts runcli.AuditOptions, path string, out, stderr io.Writer) int {
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		if _, err := fmt.Fprintln(out, "no audit log yet"); err != nil {
			return 1
		}
		return 0
	}
	var cutoff *int64
	if opts.Since != "" {
		epoch, err := auditCutoff(opts.Since, time.Now())
		if err != nil {
			fmt.Fprintln(stderr, runError+"invalid --since value")
			return 1
		}
		cutoff = &epoch
	}
	if runhistory.AuditFile(path, out, opts.Blocked, cutoff, false) != nil {
		fmt.Fprintf(stderr, runError+"cannot read runner audit log; check %s and the installed safe-core\n", path)
		return 1
	}
	return 0
}

// Safe's compact units and plain quantities need no subprocess. Calendar
// units use the machine's zone, as the shell entry removes the caller's TZ.
func auditCutoff(spec string, now time.Time) (int64, error) {
	expr, err := runhistory.Since(spec)
	if err != nil {
		return 0, err
	}
	if epoch, ok := runhistory.RelativeCutoff(expr, now, systemZone); ok {
		return epoch, nil
	}
	// Keep the full GNU date grammar for legacy expressions. Never look
	// up date via caller PATH or pass caller settings to the parser.
	cmd := exec.Command("/usr/bin/date", "-d", expr, "+%s")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	raw, err := cmd.Output()
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSuffix(string(raw), "\n"), 10, 64)
}

func systemZone() (*time.Location, error) {
	raw, err := os.ReadFile("/etc/localtime")
	if os.IsNotExist(err) {
		return time.UTC, nil
	}
	if err != nil {
		return nil, err
	}
	return time.LoadLocationFromTZData("Local", raw)
}
