//go:build linux

package lane

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/staging"
)

// The scan of the whole project is a report: it decides nothing, and no
// command waits for it. A command says what the last one found and, once a
// day, leaves a process behind that scans the project. The next command says
// what that one found.

// ScanCommand is the hidden command of the process that scans.
const ScanCommand = "scan-after-command"

// scanLimit bounds the scan, in seconds. Nobody waits for it, and it gives way
// to everything else on the machine.
const scanLimit = 30 * 60

func scanStore(h *host.Host) projectlane.ScanStore {
	return projectlane.Scans(Physical(h.Roots.Data))
}

// scan says what is known of the project and starts the scan that is due. It
// leaves the command's status alone.
func (r *Run) scan() {
	r.facts.expected = append(r.facts.expected, "scan")
	r.step("scan")
	now := time.Now().UTC()
	store := scanStore(r.Gate.Host)
	kept := store.Known(r.Project, now)
	doc := projectlane.ReportScan{Status: "not_completed", Reason: "started", ReadAt: now.Format(time.RFC3339)}
	const running = "one runs now, and the next command says what it found"
	next := ""
	switch {
	case kept.Running:
		next = running
	case kept.Due(now):
		switch started, why := r.startScan(store); {
		case why != "":
			doc.Reason, next = why, "a new one could not start ("+projectlane.ScanReasonMessages[why]+")"
		case started:
			next = "a new one runs on its own, and the next command says what it found"
		default:
			next = running
		}
	case kept.Failed != nil:
		doc.Reason, doc.ReadAt = kept.Failed.Reason, kept.Failed.ReadAt
	}
	current := kept.Last != nil && r.stillRead(kept)
	if kept.Last != nil {
		doc = *kept.Last
		doc.Earlier, doc.LockfilePublished = true, current
	}
	r.facts.scan, _ = json.Marshal(doc)
	r.Gate.Host.Errorf("%s", kept.Line(current, store.FirstTold(kept), next))
}

// stillRead reports whether the lockfile is the one the last scan read: by its
// digest, or because nobody wrote it since.
func (r *Run) stillRead(kept projectlane.KeptScan) bool {
	if kept.Lockfile != "" && r.diskLock() == kept.Lockfile {
		return true
	}
	read, err := time.Parse(time.RFC3339, kept.Last.ReadAt)
	return err == nil && !written(r.lockFiles(), read)
}

func written(files []string, since time.Time) bool {
	for _, file := range files {
		if info, err := os.Stat(file); err == nil && !info.ModTime().Before(since) {
			return true
		}
	}
	return false
}

func (r *Run) lockFiles() (files []string) {
	m, ok := r.Manager.(Several)
	if !ok {
		return []string{filepath.Join(r.Project, r.Manager.Lockfile())}
	}
	m.Document(func(dir, name string) (Committed, error) {
		files = append(files, filepath.Join(dir, name))
		return FromDisk(dir, name)
	})
	return files
}

// startScan leaves the process behind that scans the project. started is false
// when one runs already, and why names what kept it from starting.
func (r *Run) startScan(store projectlane.ScanStore) (started bool, why string) {
	h := r.Gate.Host
	if !host.Executable(h.Dir + "/safe-audit") {
		return false, "no_audit"
	}
	if r.Storage.Prepare("scans") != nil {
		return false, "failed"
	}
	claim, err := store.Claim(r.Project)
	if err != nil {
		return false, "failed"
	}
	if claim == nil {
		return false, ""
	}
	defer claim.Close()
	copied := store.Copy(r.Project)
	if !r.readable(copied) {
		os.RemoveAll(copied)
		return false, "failed"
	}
	step := *h
	step.Caller = gate.StepEnv(h.Caller)
	// The session is its own and has no terminal: neither the end of the
	// command nor a closed window ends it. The claim goes with it.
	cmd := step.Sibling(context.Background(), filepath.Base(h.Exe), append([]string{ScanCommand, r.Project, r.diskLock()}, r.lockFiles()...)...)
	cmd.Dir, cmd.ExtraFiles = "/", []*os.File{claim}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if cmd.Start() != nil {
		os.RemoveAll(copied)
		return false, "failed"
	}
	return true, ""
}

// scanFilter is a manager whose lockfile or manifest can name packages that no
// public service may hear of. ForScan gives the scan a copy without them, and
// how many it left out; nil: it could make none.
type scanFilter interface {
	ForScan(r *Run, name string, lockfile []byte) (filtered []byte, hidden int)
}

// readable makes what the scan reads when that is not the project itself: a
// copy of its lockfiles and manifests with fewer names in it. The scanners send
// what they read to public services.
func (r *Run) readable(copied string) (ok bool) {
	if os.RemoveAll(copied) != nil {
		return false
	}
	filter, ok := r.Manager.(scanFilter)
	if !ok {
		return true
	}
	inventory, err := discovery.Discover(r.Project, discovery.Options{Home: r.Gate.Host.Roots.Home, Fallback: true})
	if err != nil {
		return false
	}
	files := slices.Concat(inventory.Lockfiles, inventory.Manifests)
	slices.Sort(files)
	files = slices.Compact(files)
	replaced, hidden := map[string][]byte{}, 0
	for _, file := range files {
		raw, err := ReadFile(file)
		if err != nil {
			return false
		}
		filtered, left := filter.ForScan(r, filepath.Base(file), raw)
		if left > 0 && filtered == nil {
			return false
		}
		if left > 0 {
			replaced[file], hidden = filtered, hidden+left
		}
	}
	if hidden == 0 {
		return true
	}
	files = slices.DeleteFunc(files, func(file string) bool { return replaced[file] != nil })
	if staging.Local(r.Project, copied, files, nil) != nil {
		return false
	}
	for file, raw := range replaced {
		at := filepath.Join(copied, strings.TrimPrefix(file, r.Project))
		if os.MkdirAll(filepath.Dir(at), 0o700) != nil || WriteFile(at, raw) != nil {
			return false
		}
	}
	r.Say("project scan: %d package(s) are left out of it, so that no scanner sends their names to a public service", hidden)
	return true
}

// ScanProject is that process: ScanCommand, the project, the digest of its
// lockfile and the files that hold it. It says nothing.
func ScanProject(h *host.Host, args []string) int {
	if len(args) < 2 {
		return host.Policy
	}
	keepOnly(3)
	syscall.Setpriority(syscall.PRIO_PGRP, 0, 19)
	ctx, stop := host.Stoppable()
	defer stop()
	return scanProject(h, args, ctx.Done())
}

func scanProject(h *host.Host, args []string, halt <-chan struct{}) int {
	project, digest, files := args[0], args[1], args[2:]
	store, began := scanStore(h), time.Now().UTC()
	at := began.Format(time.RFC3339)
	kept := store.Known(project, began)
	kept.Failed = &projectlane.ReportScan{Status: "not_completed", Reason: "interrupted", ReadAt: at}
	if store.Save(kept) != nil {
		return 1
	}
	dir, copied := project, store.Copy(project)
	if Exists(copied) {
		dir = copied
		defer os.RemoveAll(copied)
	}
	g := gate.New(h)
	g.Dir = dir
	doc := scanNow(g, dir, halt)
	doc.ReadAt = at
	if doc.Summary == nil {
		kept.Failed = &doc
	} else {
		kept.Last, kept.Lockfile, kept.Failed = &doc, digest, nil
		if written(files, began) {
			kept.Lockfile = ""
		}
	}
	if store.Save(kept) != nil {
		return 1
	}
	store.Prune(began)
	return 0
}

// keepOnly closes what this process inherited by accident, but the files up to
// last: a lock of the command's caller would stay held. What it starts gets
// none of them.
func keepOnly(last int) {
	open, _ := os.ReadDir("/proc/self/fd")
	for _, entry := range open {
		fd, err := strconv.Atoi(entry.Name())
		if err != nil || fd < 3 {
			continue
		}
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
		switch {
		case errno != 0 || flags&syscall.FD_CLOEXEC != 0:
		case fd <= last:
			syscall.CloseOnExec(fd)
		default:
			syscall.Close(fd)
		}
	}
}

// scanNow runs the auditor on a directory and reads what it says.
func scanNow(g *gate.Gate, dir string, halt <-chan struct{}) projectlane.ReportScan {
	failed := func(reason string) projectlane.ReportScan {
		return projectlane.ReportScan{Status: "not_completed", Reason: reason}
	}
	if !host.Executable(g.Host.Dir + "/safe-audit") {
		return failed("no_audit")
	}
	scratch, err := g.Host.MkdirTemp("project-scan.")
	if err != nil {
		return failed("failed")
	}
	defer os.RemoveAll(scratch)
	result := scratch + "/scan-result.json"
	cmd := g.Auditor(context.Background(), "repo-audit", ".", "--deps-only", "--allow-missing-tools", "--filter-private-npm", "--grype-local-db", "--result-out", result)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, io.Discard, io.Discard
	code := runLimited(cmd, g.AtLeast(scanLimit), halt)
	select {
	case <-halt:
		return failed("interrupted")
	default:
	}
	switch {
	case code == gate.TimedOut || code == 137:
		return failed("timeout")
	case code != 0:
		return failed("failed")
	}
	raw, _ := ReadFile(result)
	doc, err := projectlane.AssembleReportScan(raw, "", false)
	if err != nil {
		return failed("no_result")
	}
	return doc
}
