//go:build linux

package lane

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/staging"
)

// finish is the one end of every command. The lock is released first, so that
// neither the scan nor a question keeps the project from the next command. The
// last line on stderr is the refusal, when there is one.
func (r *Run) finish(stop *Stop, ended syscall.Signal) gate.LaneResult {
	r.unlock()
	r.deferred = true // nothing below unwinds
	if r.scanning != nil {
		// A signal ends the scan too, and the report says so.
		r.scan()
		if ended == 0 {
			ended = r.signalled()
		}
	}
	if stop == nil || stop.Route == Refused {
		status := 0
		if stop != nil {
			status = stop.Code
		}
		if ended != 0 {
			status = 128 + int(ended)
		}
		r.writeReport(status, ended != 0)
	}
	if r.Scratch != "" {
		os.RemoveAll(r.Scratch)
	}
	if ended != 0 {
		// Said, because a command that ends on a signal reads as if nothing
		// had been installed.
		switch r.facts.published {
		case "tree":
			r.Say("interrupted after publication: the judged tree, %s and %s are in the project", r.Manager.Manifest(), r.Manager.Lockfile())
		case "lockfile":
			r.Say("interrupted after publication: the judged %s and %s are in the project; no tree was installed", r.Manager.Manifest(), r.Manager.Lockfile())
		}
		return gate.LaneResult{Code: 128 + int(ended)}
	}
	if stop != nil && stop.Route == Refused {
		r.deferred = false
		stop, ended = r.guard(func() *Stop { return r.conclude(stop) })
		if ended != 0 {
			return gate.LaneResult{Code: 128 + int(ended)}
		}
	}
	switch {
	case stop == nil && r.Plan.Then != nil:
		return gate.LaneResult{HandOver: true, Args: r.Plan.Then}
	case stop == nil:
		return gate.LaneResult{}
	case stop.Route == HandOver:
		return gate.LaneResult{HandOver: true, Args: stop.Args}
	case stop.Route == Unresolved:
		return gate.LaneResult{Unresolved: true}
	}
	return gate.LaneResult{Code: stop.Code}
}

// --- the project scan ---------------------------------------------------------

// scanLimit bounds the scan, in seconds. A command that kept the installed tree
// changed nothing, and the one that installed it had its own scan: it waits long
// enough for the cached result of that one, and no longer.
const (
	scanLimit = 60
	keptLimit = 5
)

// startScan starts the whole-project scan as soon as the project is what the
// command makes of it, beside the audits that record what was installed: both
// take seconds. The last complete one stands for a day.
func (r *Run) startScan(limit int) {
	r.facts.expected = append(r.facts.expected, "scan")
	r.scanning = make(chan scanned, 1)
	go func(done chan<- scanned) {
		defer close(done)
		began := time.Now()
		if doc := r.earlierScan(began); doc != nil {
			done <- scanned{*doc, nil}
			return
		}
		before := r.diskLock()
		reason := r.runScan(r.scanResult(), limit)
		raw, _ := ReadFile(r.scanResult())
		doc, err := projectlane.AssembleReportScan(raw, reason, projectlane.LockfilePublished(r.judgedDigests(), before, r.diskLock()))
		doc.ReadAt = began.UTC().Format(time.RFC3339)
		done <- scanned{doc, err}
	}(r.scanning)
}

type scanned struct {
	doc projectlane.ReportScan
	err error
}

func (r *Run) earlierScan(now time.Time) *projectlane.ReportScan {
	doc, lockfile := projectlane.ReportStore{Data: r.Gate.Host.Roots.Data}.EarlierScan(r.Project, now)
	if doc == nil {
		return nil
	}
	read, _ := time.Parse(time.RFC3339, doc.ReadAt)
	info, err := os.Stat(filepath.Join(r.Project, r.Manager.Lockfile()))
	doc.Earlier, doc.LockfilePublished = true, r.diskLock() == lockfile || err == nil && info.ModTime().Before(read)
	return doc
}

func (r *Run) scanResult() string { return filepath.Join(r.Scratch, "scan-result.json") }

// scan waits for the scan and says what it found, as a report: it decides
// nothing, asks nothing and leaves the command's status alone.
func (r *Run) scan() {
	end := <-r.scanning
	lines, err := []string(nil), end.err
	if err == nil {
		lines, err = projectlane.RenderReportScan(end.doc)
	}
	if err != nil {
		r.Say("project scan: its summary could not be read; the project's other ecosystems were not reported")
		return
	}
	r.facts.scan, _ = json.Marshal(end.doc)
	for _, line := range lines {
		r.Gate.Host.Errorf("%s", line)
	}
}

func (r *Run) runScan(result string, limit int) (reason string) {
	if r.signalled() != 0 {
		return "interrupted"
	}
	if !host.Executable(r.Gate.Host.Dir + "/safe-audit") {
		return "no_audit"
	}
	dir, reason := r.scanned()
	if reason != "" {
		return reason
	}
	cmd := r.Gate.Auditor(context.Background(), "repo-audit", ".", "--deps-only", "--allow-missing-tools", "--filter-private-npm", "--grype-local-db", "--result-out", result)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, io.Discard, io.Discard
	code := runLimited(cmd, r.Gate.AtLeast(limit), r.ctx.Done())
	switch {
	case r.signalled() != 0:
		return "interrupted"
	case code == gate.TimedOut || code == 137:
		return "timeout"
	case code != 0:
		return "failed"
	}
	return ""
}

// scanFilter is a manager whose lockfile or manifest can name packages that no
// public service may hear of. ForScan gives the scan a copy without them, and
// how many it left out; nil: it could make none.
type scanFilter interface {
	ForScan(r *Run, name string, lockfile []byte) (filtered []byte, hidden int)
}

// scanned is the directory the scan reads: the project, or a copy of its
// lockfiles and manifests with fewer names in it. The scanners send what they
// read to public services.
func (r *Run) scanned() (dir, reason string) {
	filter, ok := r.Manager.(scanFilter)
	if !ok {
		return r.Project, ""
	}
	inventory, err := discovery.Discover(r.Project, discovery.Options{Home: r.Gate.Host.Roots.Home, Fallback: true})
	if err != nil {
		return "", "failed"
	}
	candidates := slices.Concat(inventory.Lockfiles, inventory.Manifests)
	slices.Sort(candidates)
	replaced, hidden := map[string][]byte{}, 0
	for _, file := range slices.Compact(candidates) {
		raw, err := ReadFile(file)
		if err != nil {
			return "", "failed"
		}
		filtered, left := filter.ForScan(r, filepath.Base(file), raw)
		if left > 0 && filtered == nil {
			return "", "failed"
		}
		if left > 0 {
			replaced[file], hidden = filtered, hidden+left
		}
	}
	if hidden == 0 {
		return r.Project, ""
	}
	dir = filepath.Join(r.Scratch, "scan")
	files := slices.DeleteFunc(slices.Concat(inventory.Lockfiles, inventory.Manifests), func(file string) bool { return replaced[file] != nil })
	slices.Sort(files)
	if staging.Local(r.Project, dir, slices.Compact(files), nil) != nil {
		return "", "failed"
	}
	for file, raw := range replaced {
		at := filepath.Join(dir, strings.TrimPrefix(file, r.Project))
		if os.MkdirAll(filepath.Dir(at), 0o700) != nil || WriteFile(at, raw) != nil {
			return "", "failed"
		}
	}
	r.Say("project scan: %d package(s) are left out of it, so that no scanner sends their names to a public service", hidden)
	return dir, ""
}

func digestOf(path string) string {
	if !Regular(path) {
		return "absent"
	}
	return fileDigest(path)
}

// judgedDigests names the lockfile the decision judged and the baseline it was
// taken against.
func (r *Run) judgedDigests() []byte {
	baseline := "none"
	if r.base.File != "" {
		baseline = fileDigest(r.base.File)
	}
	raw, _ := json.Marshal(map[string]string{"target": fileDigest(r.Plan.Lockfile), "baseline": baseline})
	return raw
}

// --- the report document -------------------------------------------------------

// writeReport keeps one document of the command in safe's data, for every end
// at or after the decision. It never changes the status.
func (r *Run) writeReport(status int, interrupted bool) {
	// A command that changed nothing and passed is a build like any other.
	if !r.facts.decided || r.Plan.Unchanged && status == 0 {
		return
	}
	limit := 30 * time.Second
	if interrupted {
		limit = 2 * time.Second
	}
	said := make(chan string, 1)
	go func() { said <- r.storeReport(status) }()
	line := reportFailed
	select {
	case line = <-said:
	case <-time.After(limit):
	}
	if line != "" {
		r.Say("%s", line)
	}
}

const reportFailed = "the report could not be written in safe's data directory"

func (r *Run) storeReport(status int) string {
	d := r.decision
	r.step("report")
	report, err := json.Marshal(d.report)
	if err != nil {
		return reportFailed
	}
	graph, _ := json.Marshal(map[string]any{"graph": d.target})
	doc, err := projectlane.BuildReportDocument(projectlane.ReportInputs{
		Now: time.Now().UTC(), SafeVersion: r.Gate.Host.Version, Ecosystem: r.Manager.Ecosystem(), Verb: r.Verb, DryRun: r.Plan.DryRun, PackageLockOnly: r.Plan.LockOnly,
		Status: status, Published: r.facts.published, Report: report, Bind: r.facts.bind, Prompts: []byte(r.facts.prompts.String()),
		Scripts: r.facts.scripts, Scan: r.facts.scan, Graph: graph, Judged: r.judgedDigests(), Refused: d.refused, Expected: []byte(strings.Join(r.facts.expected, "\n")),
	})
	if err != nil {
		return reportFailed
	}
	content, err := projectlane.MarshalReportDocument(doc)
	if err != nil {
		return reportFailed
	}
	return stored(projectlane.ReportStore{Data: r.Gate.Host.Roots.Data}.Write(r.Project, content, time.Now().UTC()))
}

// stored says what kept a report from being stored, and nothing when it was.
func stored(result string, err error) string {
	switch {
	case err != nil:
		return reportFailed
	case result == projectlane.ReportTooLarge:
		return "the report was not written: it is past its size bound"
	case result == projectlane.ReportPruneFailed:
		return "the report was written; older reports of this project could not be removed"
	}
	return ""
}
