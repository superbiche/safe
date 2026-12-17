package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
)

const listUsage = "usage: safe-core run [--no-init] {host-allow|scripts-allow|block|one-shot-project} [list|ls]"
const runError = "\033[31msafe run:\033[0m "
const untrustedProjects = "the one-shot project store cannot be trusted as the operator's own: it is ignored, so no project is on the one-shot route (this is not an empty list)"

func projectList(r roots.Roots) (string, error) {
	return runhistory.ProjectList(projectlane.OneShotStore{Home: r.Home, Config: r.Config})
}

// A diagnostic can contain a decoded JSON key. Keep it on one line and
// inside one field of the shell's NUL-delimited reply.
func projectListError(err error) string {
	return strings.NewReplacer("\x00", "\\u0000", "\n", "\\n", "\r", "\\r").Replace(err.Error())
}

// The native entry supports only complete list commands. Reject shim
// selectors, extra operands and other operations before opening any root.
func nativeRun(args []string, out, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h" || args[0] == "help") {
		_, err := fmt.Fprintln(out, listUsage)
		if err != nil {
			return 1
		}
		return 0
	}
	plan := runcli.Dispatch("safe-run", args)
	usage := func() int {
		fmt.Fprintln(stderr, listUsage)
		return 2
	}
	if plan.Prefix > 1 || (plan.Prefix == 1 && args[0] != "--no-init") || len(args) > plan.Prefix+2 {
		return usage()
	}
	var file string
	switch plan.Action + ":" + plan.Operation {
	case "host-allow:list", "scripts-allow:list":
		file = plan.Action + ".json"
	case "block:block-list":
		file = "blocked.json"
	case "one-shot-project:list":
		// Always read-only, even without --no-init.
	default:
		return usage()
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	var body string
	if plan.Action == "one-shot-project" {
		body, err = projectList(r)
		if err != nil {
			fmt.Fprintln(stderr, "safe-core: one-shot-store: the store cannot be trusted:", projectListError(err))
			fmt.Fprintln(stderr, runError+untrustedProjects)
			return 3
		}
	} else {
		// Preserve the record's spelling through symlinks followed by "..".
		config, data := r.Config+"/run", r.Data+"/run"
		if plan.Startup == "init" && runconfig.Init(config, data) != nil {
			fmt.Fprintf(stderr, runError+"cannot initialize runner stores; check %s and %s and the installed safe-core\n", config, data)
			return 1
		}
		path := config + "/" + file
		body, err = runhistory.List(plan.Action, path)
		if err != nil {
			fmt.Fprintf(stderr, runError+"cannot read %s list; check %s\n", plan.Action, path)
			if plan.Action == "block" && err == os.ErrNotExist {
				return 2
			}
			return 1
		}
	}
	if n, err := io.WriteString(out, body); err != nil || n != len(body) {
		return 1
	}
	return 0
}
