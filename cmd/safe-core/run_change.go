package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
)

const runInfo = "\033[36msafe run:\033[0m "
const runWarning = "\033[33msafe run:\033[0m "

func terminalFile(w any) bool {
	f, ok := w.(*os.File)
	return ok && isTerminal(f)
}

func grantOperation(family, verb string) bool {
	if family == "host-allow" {
		return verb == "add" || verb == "remove" || verb == "update"
	}
	return (family == "one-shot-project" || family == "scripts-allow") && (verb == "add" || verb == "remove")
}

func changeOperation(family, verb string) bool {
	switch family {
	case "block":
		return verb == "add" || verb == "remove" || verb == "import"
	case "private-registry":
		return privateEdit(verb)
	default:
		return grantOperation(family, verb)
	}
}

// A writer may have committed even if it failed to report completion.
// Only inspect its reply and process status. Never reopen the store.
func checkRunChange(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 2 || !changeOperation(args[0], args[1]) {
		return 2
	}
	family, verb := args[0], args[1]
	f, ok := toolFields(in)
	if !ok || len(f) != 6 || f[0] != "run-change/2" || f[1] != family ||
		f[2] != verb || f[4] != "end" || f[5] != "rc=0" {
		return 3
	}
	switch f[3] {
	case "0", "1":
	case "4": // Committed project decision, directory sync failed.
		if family != "one-shot-project" {
			return 3
		}
	case "102":
		if family == "block" || (verb == "remove" && (family == "host-allow" || family == "scripts-allow")) {
			return 3
		}
	default:
		return 3
	}
	return writeToolFields(out, []string{"run-change-check/1", family, verb, f[3]})
}

// The shell already handled startup. Its stdout context is only an audit
// label. Both operator checks always inspect this process's stdin and markers.
func runChange(args []string, stdin io.Reader, out, stderr io.Writer) int {
	if len(args) < 4 || !changeOperation(args[0], args[1]) {
		return 2
	}
	// Older cores reject the new audit label before attempting a write.
	context, checked := strings.CutPrefix(args[2], "checked-")
	if context != "interactive" && context != "non-tty" {
		return 2
	}
	seconds, err := strconv.ParseUint(args[3], 10, 32)
	if err != nil || seconds < 90 || seconds > 99999 {
		return 2
	}
	family, verb, rest := args[0], args[1], args[4:]
	if family == "block" {
		if len(rest) != 1 || rest[0] == "" {
			return 2
		}
	} else if family == "private-registry" {
		if len(rest) < 2 || (rest[0] != "skip" && rest[0] != "init") || rest[1] == "" || (verb != "add" && len(rest) != 2) {
			return 2
		}
	} else if family != "one-shot-project" && (len(rest) == 0 || rest[0] == "" || (verb == "remove" && len(rest) != 1)) {
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	var rc int
	if family == "block" {
		rc = nativeBlock(r.Config+"/run", verb, rest[0], stderr)
	} else if family == "private-registry" {
		rc = changePrivate(r, verb, rest[1:], rest[0] == "init", stdin, stderr)
	} else if family == "host-allow" && verb != "remove" {
		rc = changeHost(r, verb, rest, stdin, stderr, context == "interactive", time.Duration(seconds)*time.Second)
	} else if family == "host-allow" {
		// The shell refreshes the signed export only after a confirmed write.
		_, rc = revokeHost(r, rest[0], context == "interactive", stderr)
	} else {
		rc = changeGrant(r, family, verb, rest, stdin, stderr, context == "interactive", time.Duration(seconds)*time.Second)
	}
	header := "run-change/1"
	if checked {
		header = "run-change/2"
	}
	return writeToolFields(out, []string{header, family, verb, strconv.Itoa(rc)})
}

func changeGrant(r roots.Roots, family, verb string, args []string, stdin io.Reader, stderr io.Writer, interactive bool, timeout time.Duration) int {
	if family == "scripts-allow" {
		return changeScripts(r, verb, args, stdin, stderr, timeout)
	}
	store := projectlane.OneShotStore{Home: r.Home, Config: r.Config}
	rc := oneShotChange(verb, store, args, stdin, stderr, func(_ []projectlane.OneShotPlan, paths []string) {
		reportProjects(r.Data+"/run/audit.log", verb, paths, interactive, stderr)
	})
	switch rc {
	case 1:
		fmt.Fprintln(stderr, runError+"the change was NOT recorded")
	case 4:
		fmt.Fprintln(stderr, runWarning+"the change is committed and visible, but its durability is uncertain (the directory sync failed)")
	}
	return rc
}

func reportProjects(log, verb string, paths []string, interactive bool, stderr io.Writer) {
	event, notice := "ONE_SHOT_PROJECT_ADD", "project put on the one-shot route: "
	if verb == "remove" {
		event, notice = "ONE_SHOT_PROJECT_REMOVE", "project taken off the one-shot route: "
	}
	label := "non-tty"
	if interactive {
		label = "interactive"
	}
	zone, err := systemZone()
	for _, path := range paths {
		quoted := runhistory.ProjectPath(path)
		fmt.Fprintln(stderr, runInfo+notice+quoted)
		if err != nil || runhistory.Append(log, "audit", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), "one-shot-project", quoted, event, label, "", ""}) != nil {
			fmt.Fprintln(stderr, runWarning+"the audit log could not be written for "+quoted+" (the change stands: it is committed in the store)")
		}
	}
}
