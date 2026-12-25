// Package treescan is the scanning half of safe-audit: it audits the project
// trees of this machine and, over SSH, of the operator's other ones, and
// keeps the reports.
//
// Three layers:
//
//   - collector runs the scanners over one tree of the machine it runs on and
//     returns what they answered (evidence). It asks no public service about
//     a private package (private).
//   - run holds one command of the operator: the machines it names, the
//     strategy for each, the report built from the evidence and its history.
//   - agent is the same program on another machine: run copies this binary
//     there for the time of the command and starts a collector with it.
package treescan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
)

// status ends a command whose reason is already on stderr. Any other error is
// printed as the last line, and the command ends with 1.
type status int

func (s status) Error() string { return "exit " + strconv.Itoa(int(s)) }

const skipped = status(2) // the operator, or nobody, answered to go on

// run is one command.
type run struct {
	h       *host.Host
	ctx     context.Context
	config  string // the audit stores
	data    string
	work    string // private scratch, removed at the end
	tools   *audittool.Finder
	remotes map[string]*remote
}

// start gives do its scratch directory and ends what it leaves behind: the
// directories on other machines, and on an interruption the scanners.
func start(h *host.Host, do func(*run) error) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	work, err := h.MkdirTemp("scan.")
	if err != nil {
		return audittool.Fail(h, "cannot create a scratch directory in %s", h.Scratch())
	}
	defer os.RemoveAll(work)
	r := &run{
		h: h, ctx: ctx, work: work, config: h.Roots.Config + "/audit", data: h.Roots.Data + "/audit",
		tools: audittool.New(h), remotes: map[string]*remote{},
	}
	err = do(r)
	for _, machine := range r.remotes {
		machine.close()
	}
	var code status
	var missing *host.MissingTool
	switch {
	case ctx.Err() != nil:
		audittool.Warnf(h, "interrupted; stopped the active scanners")
		return 130
	case errors.As(err, &code):
		return int(code)
	case errors.As(err, &missing):
		return h.Refuse(host.Policy, "%v", missing)
	case err != nil:
		return audittool.Fail(h, "%v", err)
	}
	return 0
}

func (r *run) machinesFile() string { return r.config + "/machines.json" }
func (r *run) toolsFile() string    { return r.config + "/tools.json" }

func (r *run) scratch(pattern string) (string, error) { return os.MkdirTemp(r.work, pattern) }

// checkHosts refuses, before the first machine is touched, a selection ssh
// would read as an option, and one this machine has no ssh for.
func (r *run) checkHosts(targets []auditmachine.Machine) error {
	for _, m := range targets {
		switch {
		case m.Kind != "local" && m.Kind != "ssh":
			return fmt.Errorf("machine %s has no type safe knows (local or ssh) in %s", gate.ShellWord(m.Name), r.machinesFile())
		case m.Kind == "ssh" && len(m.Host) > 0 && m.Host[0] == '-':
			return fmt.Errorf("machine %s: its host %s in %s starts with a dash, which ssh would read as an option; refused", gate.ShellWord(m.Name), gate.ShellWord(m.Host), r.machinesFile())
		case m.Kind == "ssh":
			for _, name := range []string{"ssh", "scp"} {
				if _, err := host.Tool(name); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// first returns the first line a tool prints about itself, on either output.
func versionLine(cmd *exec.Cmd) string {
	out, stderr, _ := output(cmd)
	for _, text := range [][]byte{out, stderr} {
		for line := range lines(text) {
			return audittool.Clean(line)
		}
	}
	return ""
}
