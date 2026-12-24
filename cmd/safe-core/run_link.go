package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
)

func nativeLinks(r roots.Roots, verb string, public bool, stderr io.Writer) int {
	term, stopTerm := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stopTerm()
	ctx, stop := signal.NotifyContext(term, os.Interrupt, syscall.SIGPIPE)
	defer stop()
	err := runconfig.ChangeLinks(ctx, r.Config+"/run/config.json", r.Bin, callerValue("PATH"), verb, stderr)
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
