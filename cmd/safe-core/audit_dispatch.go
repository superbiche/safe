package main

import (
	"io"
	"path/filepath"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/auditmachine"
)

// Only the argument vector travels down this pipe. stdin of the auditor
// itself belongs to the command (in particular, scanner-batch).
func auditDispatch(args []string, in io.Reader, out io.Writer) int {
	entry := len(args) == 2 && args[0] == "--entry" && args[1] != ""
	if len(args) != 0 && !entry {
		return 2
	}
	argv, ok := toolFields(in)
	if !ok {
		return 3
	}
	if entry {
		e, err := auditcli.ParseEntry(argv, args[1])
		if err != nil {
			return commandError(out, err)
		}
		if e.Command == "capabilities" && e.Body == "" {
			return 3
		}
		return writeToolFields(out, append([]string{e.Command, e.Startup, e.Body, e.Stores}, e.Options...))
	}
	// Older installed shells consume exactly three fields during an upgrade.
	plan, err := auditcli.Dispatch(argv)
	if err != nil {
		return commandError(out, err)
	}
	body := ""
	if plan.Command == "help" {
		body = auditcli.Help
	}
	return writeToolFields(out, []string{plan.Command, plan.Startup, body})
}

// Keep writes separate from planning. The auditor calls this only after
// checking the command binding, the complete reply and scratch readiness.
func auditStores(args []string, out io.Writer) int {
	if len(args) != 3 || (args[0] != "all" && args[0] != "batch") || !filepath.IsAbs(args[1]) || !filepath.IsAbs(args[2]) {
		return 2
	}
	cache, err := auditmachine.InitStores(args[1], args[2], args[0] == "all")
	if err != nil {
		if cache {
			return 4
		}
		return 3
	}
	if _, err := io.WriteString(out, "ready"); err != nil {
		return 3
	}
	return 0
}
