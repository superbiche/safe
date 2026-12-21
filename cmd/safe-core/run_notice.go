package main

import (
	"fmt"
	"io"
	"strconv"

	"github.com/superbiche/safe/internal/runcli"
)

const disabledProxyWarning = "[safe run] WARNING: --proxy ignored because network is disabled"

// Report the already selected notice. The proxy warning precedes parsing,
// whereas the pin notice describes a sandbox route, never a host grant.
func runNotice(args []string, in io.Reader, out, stderr io.Writer) int {
	if len(args) != 2 || runnerLabel(args[0]) == "" {
		return 2
	}
	kind, reason := args[0], args[1]
	fields, ok := toolFields(in)
	if !ok {
		return 3
	}
	code := 0
	switch reason {
	case "proxy":
		if len(fields) != 0 {
			return 3
		}
		fmt.Fprintln(stderr, disabledProxyWarning)
	case "pin":
		if kind == "npm" || len(fields) != 3 || (fields[0] != "interactive" && fields[0] != "non-tty") || fields[2] == "" {
			return 3
		}
		p := runcli.ParsePackage(kind, fields[1])
		if p.Role != "bare" || p.Name != fields[1] {
			return 3
		}
		r, err := loadRoots()
		if err != nil {
			return 3
		}
		label := runnerLabel(kind)
		if !launchAudit(r, stderr, label, p.Name+"@"+fields[2], "INFO", fields[0], "HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS", "runner="+label) {
			code = 1
			break
		}
		fmt.Fprintf(stderr, runInfo+"host-allow ignored for %s (no --ignore-scripts equivalent); using sandbox\n", label)
	default:
		return 2
	}
	return writeToolFields(out, []string{"run-notice/1", kind, reason, strconv.Itoa(code)})
}
