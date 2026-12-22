package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

func linkVerb(verb string) bool { return verb == "link" || verb == "link-force" || verb == "unlink" }

// run-link never initializes stores. The shell has already done startup.
// A system-directory handoff is valid only before the first move.
func runLink(args []string, out, stderr io.Writer) int {
	// An older core rejects the extra argument before moving a runner.
	header := "run-link/1"
	if len(args) == 2 && args[1] == "--checked" {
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
