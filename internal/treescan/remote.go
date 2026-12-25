package treescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/superbiche/safe/internal/auditmachine"
	"github.com/superbiche/safe/internal/auditremote"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/staging"
)

// remote is another machine with a copy of this program on it.
type remote struct {
	*auditremote.Guest
	r *run
	m auditmachine.Machine
}

func (o *remote) close() {
	if o.Guest != nil {
		o.Guest.Close()
	}
}

// remote puts the program on a machine, once per command.
func (r *run) remote(m auditmachine.Machine) (*remote, error) { return r.reach(m, false) }

// reach also says, for a scan, which scanners the machine lacks before the
// program is copied there: the operator can stop here and install them.
func (r *run) reach(m auditmachine.Machine, scan bool) (*remote, error) {
	if o := r.remotes[m.Name]; o != nil {
		return o, nil
	}
	session := auditremote.Session{Home: r.h.Roots.Home, Socket: r.h.Caller.Get("SSH_AUTH_SOCK")}
	guest, err := session.Open(r.ctx, r.h.Deadline("SAFE_AUDIT_SSH_CONNECT_TIMEOUT"), m.Host, auditmachine.CoreTools(), r.h.Stderr)
	if err == nil {
		if scan && len(guest.Lacks) > 0 {
			audittool.Warnf(r.h, "%s: it does not have %s; safe audit setup %s --bundle <scanners.tar.gz> installs them there (safe audit setup --create-bundle makes the bundle from the scanners of this machine)",
				m.Name, strings.Join(guest.Lacks, ", "), gate.ShellWord(m.Name))
		}
		if err = guest.Load(r.ctx, r.h.Exe); err != nil {
			guest.Close()
		}
	}
	var other *auditremote.Platform
	switch {
	case errors.As(err, &other):
		return nil, fmt.Errorf("%s: cannot scan this machine from here: %v. Run safe audit on that machine", m.Name, other)
	case err != nil && host.ExitCode(err) == 126 && !errors.Is(err, auditremote.ErrUnreachable):
		return nil, fmt.Errorf("%s: cannot copy safe to this machine: %v", m.Name, err)
	case err != nil:
		return nil, err
	}
	o := &remote{guest, r, m}
	r.remotes[m.Name] = o
	return o, nil
}

// ask sends an order and reads the JSON of its reply.
func (o *remote) ask(task order, reply any) error {
	task.Verbose = o.r.h.Verbose()
	var out bytes.Buffer
	if err := o.Call(o.r.ctx, task, &out); err != nil {
		if exit := new(exec.ExitError); errors.As(err, &exit) && exit.ExitCode() == 126 {
			return errors.New("the program does not start in the temporary directory of that account; set TMPDIR there to a directory that can run programs")
		}
		return err
	}
	if err := json.Unmarshal(out.Bytes(), reply); err != nil {
		return errors.New("its reply is not complete")
	}
	return nil
}

func (o *remote) detect() (auditmachine.Entry, error) {
	var entry auditmachine.Entry
	if err := o.ask(order{Op: "detect"}, &entry); err != nil {
		return nil, fmt.Errorf("%s: tool detection failed: %v", o.m.Name, err)
	}
	return entry, nil
}

// stage copies the files of the scan to dest on this machine.
func (o *remote) stage(j job, dest string) error {
	file, err := os.CreateTemp(o.r.work, "transfer.")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	mode := j.mode
	if j.inventory != "" && mode == "full" {
		// The SBOM was already built on the remote host; stage only the
		// first-party files that scanTree actually inspects locally.
		mode = "first-party"
	}
	// The archive is read once its sender is done without an error.
	if err := o.Call(o.r.ctx, order{Op: "stage", Verbose: o.r.h.Verbose(), Target: j.target, Mode: mode, Fallback: j.fallback}, file); err != nil {
		return err
	}
	if _, err := file.Seek(0, 0); err != nil {
		return err
	}
	return staging.Archive(dest, file)
}

// scanRemote audits a tree of another machine. A full scan prefers to run
// there, since the tree holds everything that is installed: with the scanners
// of that machine, else with a copy of this one's syft. The other modes copy
// the files they read and scan them here.
func (r *run) scanRemote(m auditmachine.Machine, j job) (string, error) {
	o, err := r.reach(m, true)
	switch {
	case errors.Is(err, auditremote.ErrUnreachable):
		audittool.Warnf(r.h, "%s: host unreachable; skipping scan", m.Name)
		return "", nil
	case errors.As(err, new(*exec.ExitError)):
		audittool.Warnf(r.h, "%s: remote transport failed", m.Name)
		return "", status(host.ExitCode(err))
	case err != nil:
		return "", err
	}
	if err := r.detect(m, true); err != nil {
		return "", err
	}
	project := j.target
	if !j.fallback {
		project = ""
	}
	if err := r.coreTools(m, project); err != nil {
		return "", err
	}
	for step, code := "start", 0; ; {
		if step, err = auditmachine.Next("ssh", j.mode, step, code); err != nil {
			return "", fmt.Errorf("%s: cannot choose scan strategy", m.Name)
		}
		if r.ctx.Err() != nil {
			return "", r.ctx.Err()
		}
		code = 0
		switch step {
		case "remote-ready":
			// The requirement files of the command are on this machine.
			if len(j.options.Requirements) > 0 || !r.readyThere(o) {
				code = 1
			}
		case "local-ready":
			for _, tool := range auditmachine.CoreTools() {
				if r.tools.Resolve(tool) == "" {
					code = 1
				}
			}
		case "ssh-remote-direct":
			var ev evidence
			if err := o.ask(order{Op: "scan", Target: j.target, Mode: j.mode, Fallback: j.fallback, Registries: j.private.view.List().Registries}, &ev); err != nil {
				audittool.Warnf(r.h, "%s: remote direct scan failed (%v), falling back to staged local scan", m.Name, err)
				code = 1
				continue
			}
			j.strategy, j.private.omitted = step, ev.Omitted
			report, _, err := r.publish(&ev, j)
			return report.Tools.DegradedSummary(), err
		case "ssh-remote-tunneled":
			tunneled := j
			if tunneled.inventory, err = r.inventoryThere(o, j); err != nil {
				audittool.Warnf(r.h, "%s: tunneled remote scan failed (%v), falling back", m.Name, err)
				code = 1
				continue
			}
			tunneled.strategy = step
			return r.scanCopy(o, tunneled)
		case "ssh-stage-local":
			j.strategy = step
			return r.scanCopy(o, j)
		}
	}
}

// readyThere reports whether the scanners of the machine can do the scan.
func (r *run) readyThere(o *remote) bool {
	entry, err := r.recorded(o.m)
	return err == nil && len(entry.Missing(auditmachine.CoreTools())) == 0 && r.grypeHealthy(o.m)
}

// inventoryThere catalogs the tree with this machine's syft and returns the
// file of the SBOM.
func (r *run) inventoryThere(o *remote, j job) (string, error) {
	program, err := r.program("syft")
	if err != nil {
		return "", err
	}
	there, err := o.Put(r.ctx, program, "syft")
	if err != nil {
		return "", err
	}
	var sbom json.RawMessage
	if err := o.ask(order{Op: "sbom", Target: j.target, Mode: j.mode, Fallback: j.fallback, File: there}, &sbom); err != nil {
		return "", err
	}
	var doc struct {
		Components []json.RawMessage `json:"components"`
	}
	if json.Unmarshal(sbom, &doc) != nil || doc.Components == nil {
		return "", errors.New("remote syft output missing components array")
	}
	file, err := os.CreateTemp(r.work, "sbom.")
	if err != nil {
		return "", err
	}
	_, err = file.Write(sbom)
	if closed := file.Close(); err == nil {
		err = closed
	}
	return file.Name(), err
}

func (r *run) scanCopy(o *remote, j job) (string, error) {
	dir, err := r.scratch("tree.")
	if err != nil {
		return "", err
	}
	if err := o.stage(j, dir+"/tree"); err != nil {
		return "", fmt.Errorf("%s: remote staging failed (%v); this scan produced no verdict", o.m.Name, err)
	}
	return r.scanTree(dir+"/tree", j)
}
