package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/runconfig"
)

// links replaces the system runners with links to the runner, or restores
// them. A runner in a directory this user cannot write is moved through sudo.
func (r *runner) links(verb string) int {
	rc := nativeLinks(r.r, verb, true, r.h.Stderr)
	if rc != 77 {
		return rc
	}
	term, stopTerm := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stopTerm()
	ctx, stop := signal.NotifyContext(term, os.Interrupt)
	defer stop()
	err := runconfig.SystemLinks(ctx, r.config()+"/config.json", r.r.Bin, callerValue("PATH"), verb, sudoOps{r.h}, r.h.Stderr)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, context.Canceled):
		if term.Err() != nil {
			return 143
		}
		return 130
	case errors.Is(err, jsonfile.ErrBusy):
		return r.fail("another runner configuration writer is busy; retry the command")
	}
	return r.fail("%s", reportError(err))
}

// sudoOps runs each change directly when this user can write the directory,
// else through sudo at the operator's terminal.
type sudoOps struct{ h *host.Host }

func (s sudoOps) run(path string, argv ...string) error {
	if syscall.Access(filepath.Dir(path), 2) != nil {
		argv = append([]string{"sudo"}, argv...)
	}
	cmd := s.h.Command(context.Background(), argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.h.Stdin, s.h.Stderr, s.h.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %s: %w", argv[0], path, err)
	}
	return nil
}

func (s sudoOps) Move(from, to string) error { return s.run(to, "mv", "-T", "--", from, to) }
func (s sudoOps) Link(target, path string) error {
	return s.run(path, "ln", "-sfT", "--", target, path)
}
func (s sudoOps) Remove(path string) error { return s.run(path, "rm", "-f", "--", path) }
