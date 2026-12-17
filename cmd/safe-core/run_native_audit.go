package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runhistory"
)

func nativeAudit(opts runcli.AuditOptions, path string, out, stderr io.Writer) int {
	if opts.Problem != "" {
		fmt.Fprintln(stderr, runError+opts.Problem)
		return 1
	}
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
