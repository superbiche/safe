package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

func linkVerb(verb string) bool { return verb == "link" || verb == "link-force" || verb == "unlink" }

// The shell holds the same configuration lock across both reads and all
// moves. Verify the complete proposal before the shell uses even one path.
func runLinkPlan(args []string, in io.Reader, out, stderr io.Writer) int {
	if len(args) != 2 || !linkVerb(args[0]) || (args[1] != "prepare" && args[1] != "verify") {
		return 2
	}
	verb, verify := args[0], args[1] == "verify"
	var proposal []string
	if verify {
		var ok bool
		proposal, ok = toolFields(in)
		if !ok {
			return 3
		}
	}
	r, err := loadRoots()
	if err != nil {
		return 3
	}
	file := r.Config + "/run/config.json"
	var notes strings.Builder
	targets, err := runconfig.SystemLinkPlan(file, r.Bin, os.Getenv("PATH"), verb, &notes)
	if err != nil {
		if !verify {
			fmt.Fprintln(stderr, runError+reportError(err))
		}
		return 3
	}
	fields := []string{"run-link-plan/2", verb, file, r.Bin + "/safe-run"}
	for _, t := range targets {
		action := "backup"
		if verb == "unlink" {
			action = "restore"
		} else if t.Preserve {
			action = "preserve"
		}
		fields = append(fields, t.Name, t.Path, action)
	}
	if verify {
		if !slices.Equal(fields, proposal) {
			return 3
		}
		if _, err := io.WriteString(stderr, notes.String()); err != nil {
			return 3
		}
		return writeToolFields(out, []string{"verified-link-plan/2", verb})
	}
	return writeToolFields(out, fields)
}

// Bind the shell's locked configuration and destination to this installation.
// The shell checks both the receipt and our exit status before reporting success.
func runLinkAliases(args []string, out, stderr io.Writer) int {
	if len(args) != 2 {
		return 2
	}
	r, err := loadRoots()
	if err != nil || args[0] != r.Config+"/run/config.json" || args[1] != r.Bin {
		return 3
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt, syscall.SIGPIPE)
	defer stop()
	code := "0"
	if err := runconfig.LinkAliases(ctx, r.Bin, stderr); err != nil {
		fmt.Fprintln(stderr, runError+reportError(err))
		code = "1"
	}
	return writeToolFields(out, []string{"run-link-aliases/1", r.Bin, code})
}

// run-link never initializes stores. The shell has already done startup.
// A system-directory handoff is valid only before the first move.
func runLink(args []string, out, stderr io.Writer) int {
	// An older core rejects the extra argument before moving a runner.
	header := "run-link/1"
	if len(args) == 2 && (args[1] == "--checked" || args[1] == "--checked-aliases") {
		header = "run-link/2"
	} else if len(args) != 1 {
		return 2
	}
	if !linkVerb(args[0]) {
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	rc := nativeLinks(r, args[0], true, stderr)
	return writeToolFields(out, []string{header, args[0], strconv.Itoa(rc)})
}

// Only a confirmed preflight can delegate to the shell. Never replay a
// transaction to find out whether it already changed the filesystem.
func checkRunLink(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 || !linkVerb(args[0]) {
		return 2
	}
	verb := args[0]
	f, ok := toolFields(in)
	if !ok || len(f) != 5 || f[0] != "run-link/2" || f[1] != verb || f[3] != "end" || f[4] != "rc=0" {
		return 3
	}
	result := f[2]
	switch result {
	case "0", "1", "130", "143":
	case "77":
		r, err := loadRoots()
		if err != nil || !runconfig.NeedsSystemDir(r.Config+"/run/config.json", r.Bin, os.Getenv("PATH"), verb) {
			return 3
		}
		result = "system"
	default:
		return 3
	}
	return writeToolFields(out, []string{"run-link-check/1", verb, result})
}

func nativeLinks(r roots.Roots, verb string, public bool, stderr io.Writer) int {
	term, stopTerm := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stopTerm()
	ctx, stop := signal.NotifyContext(term, os.Interrupt, syscall.SIGPIPE)
	defer stop()
	err := runconfig.ChangeLinks(ctx, r.Config+"/run/config.json", r.Bin, os.Getenv("PATH"), verb, stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, context.Canceled):
		if term.Err() != nil {
			return 143
		}
		return 130
	case errors.Is(err, runconfig.ErrSystemDir):
		if public {
			return 77
		}
		fmt.Fprintln(stderr, runError+"runner directory requires privileges; use safe run link or safe run unlink")
	case errors.Is(err, jsonfile.ErrBusy):
		fmt.Fprintln(stderr, runError+"another runner configuration writer is busy; retry the command")
	default:
		fmt.Fprintln(stderr, runError+reportError(err))
	}
	return 1
}
