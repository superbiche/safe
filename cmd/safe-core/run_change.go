package main

import (
	"fmt"
	"io"
	"os"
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
