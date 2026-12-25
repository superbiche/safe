//go:build linux

package lane

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/projectlane"
)

// finish is the one end of every command. The lock is released first, so that
// no question keeps the project from the next command. The last line on stderr
// is the refusal, when there is one.
func (r *Run) finish(stop *Stop, ended syscall.Signal) gate.LaneResult {
	r.unlock()
	r.deferred = true // nothing below unwinds
	if r.facts.settled {
		r.scan()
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
