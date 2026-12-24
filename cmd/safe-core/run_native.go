package main

import (
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

const runnerVersionLine = "safe run " + runprobe.Version + "\n"
const runError = "\033[31msafe run:\033[0m "
const disabledProxyWarning = "[safe run] WARNING: --proxy ignored because network is disabled"
const untrustedProjects = "the one-shot project store cannot be trusted as the operator's own: it is ignored, so no project is on the one-shot route (this is not an empty list)"

func projectList(r roots.Roots) (string, error) {
	return runhistory.ProjectList(projectlane.OneShotStore{Home: r.Home, Config: r.Config})
}

// A diagnostic can contain a decoded JSON key. Keep it on one line.
func reportError(err error) string {
	return strings.NewReplacer("\x00", "\\u0000", "\n", "\\n", "\r", "\\r").Replace(err.Error())
}

var collectRunProbes = func(r roots.Roots) (runhistory.Probes, error) {
	return runprobe.CollectFrom(r, callerValue("PATH"))
}
