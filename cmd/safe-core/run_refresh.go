package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

// Older shells still refresh after run-change themselves. Keep that writer
// independent and handle only confirmed edits here. The receipt confirms
// completion of the check, including skips and warnings, not publication.
func runRefresh(args []string, stdin io.Reader, out, stderr io.Writer) int {
	if len(args) != 1 || (args[0] != "host-allow" && args[0] != "private-registry") {
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	refreshAfterEdit(r, args[0], stdin, stderr)
	return writeToolFields(out, []string{"run-refresh/1", args[0], "handled"})
}

// Both entry points sign the local stores only, at the default destination.
// Stdout may be a receipt pipe. The signers recheck the operator boundary.
func refreshAfterEdit(r roots.Roots, family string, stdin io.Reader, stderr io.Writer) {
	refreshExport(r, family, operatorTerminal(stdin, os.Getenv), stderr, func() int {
		if family == "private-registry" {
			return nativePrivateExport(r, "", true, stdin, io.Discard, stderr)
		}
		return nativeHostSign(r, "", stdin, stderr)
	})
}

func refreshExport(r roots.Roots, family string, operator bool, stderr io.Writer, sign func() int) {
	file := r.Config + "/run/config.json"
	cfg, err := runconfig.Read(file)
	enabled, settingErr := cfg.Setting("auto-export")
	if err != nil || settingErr != nil {
		fmt.Fprintln(stderr, runWarning+"could not read follow.auto_export; check "+file+" and refresh the signed export manually")
		return
	}
	if enabled != "true" {
		return
	}
	host, err := shortHost()
	if err != nil || strings.Contains(host, "/") {
		return
	}
	dir := r.Home + "/Sync/state/safe/"
	dest := dir + "host-allow." + host + ".json"
	regular := func(path string) bool {
		info, err := os.Stat(path)
		return err == nil && info.Mode().IsRegular()
	}
	switch family {
	case "host-allow":
		if !regular(dest) {
			return
		}
		const recovery = "; followers keep the previous grants until you run: safe run host-allow export --sign"
		if !operator {
			fmt.Fprintln(stderr, runWarning+"host-allow changed, but the signed export "+dest+" was not refreshed (no operator terminal)"+recovery)
			return
		}
		fmt.Fprintln(stderr, runInfo+"republishing the signed export for followers")
		if sign() != 0 {
			fmt.Fprintln(stderr, runWarning+"host-allow changed, but the signed export was not refreshed"+recovery)
		}
	case "private-registry":
		// A host origin also publishes its first private statement on an edit.
		if !privtrust.ValidHost(host) || (!regular(dest) && !regular(dir+"private-registries."+host+".json")) {
			return
		}
		if !operator {
			fmt.Fprintln(stderr, runWarning+"private-registry trust changed, but the signed statement was not refreshed (no operator terminal); followers keep the previous one until you run: safe run private-registry export --sign")
			return
		}
		fmt.Fprintln(stderr, runInfo+"republishing the signed private-registry statement for followers")
		if sign() != 0 {
			fmt.Fprintln(stderr, runWarning+"private-registry trust changed; inspect the statement, signature and audit log before retrying: safe run private-registry export --sign")
		}
	}
}
