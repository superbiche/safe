//go:build linux

package lane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// publish gives the project the plan that was judged: the frozen install runs
// in a staging directory, its tree is compared with the judged lockfile, and
// only then do the files and the tree take their places.
func (r *Run) publish() *Stop {
	if m, ok := r.Manager.(Elsewhere); ok {
		return r.publishElsewhere(m)
	}
	previous := r.readPreviousTree()
	if r.Plan.DryRun {
		r.Say("--dry-run: nothing was written to the project")
		r.sayScripts(false, previous, false)
		return nil
	}
	if m, ok := r.Manager.(Settler); ok && !r.Plan.LockOnly && len(r.Plan.Roots) == 0 && m.Settled(r) {
		if stop := r.recordPlan(); stop != nil {
			return stop
		}
		r.facts.published = "unchanged"
		r.Say("the installed tree is already the one of the judged %s: nothing was installed", r.Manager.Lockfile())
		return nil
	}
	request, stop := r.Manager.Publication(r)
	if stop != nil {
		return stop
	}
	if stop := r.recordPlan(); stop != nil {
		return stop
	}
	report := r.bind(request)
	stop = r.bindOutcome(request, report)
	if stop != nil {
		r.deferred = false
		return stop
	}
	r.facts.published, r.facts.carried = "tree", report.Carried
	kept := report.Reason == projectlane.ReasonKept
	if r.Plan.LockOnly {
		r.facts.published = "lockfile"
	}
	r.step("scan")
	if kept {
		r.startScan(keptLimit)
	} else {
		r.startScan(scanLimit)
	}
	r.logPrivate()
	if !r.Plan.LockOnly {
		// The tree is in place: only now is anything recorded about it.
		r.recordConfirmed(report)
		r.recordClosures(report)
		r.auditRoots(report)
	}
	// What a signal had to wait for is done.
	r.deferred = false
	r.checkpoint()
	if r.Plan.InstalledBy != "" {
		r.Say("the judged %s and %s are in the project; %s", r.Manager.Manifest(), r.Manager.Lockfile(), r.Plan.InstalledBy)
		return nil
	}
	if r.Plan.LockOnly {
		r.Say("%s: the judged %s and %s were published; no tree was installed", r.Plan.LockOnlyOption, r.Manager.Manifest(), r.Manager.Lockfile())
		r.sayScripts(false, previous, false)
		return nil
	}
	if kept {
		r.Say("%s is the one an earlier command installed for this %s: it was kept, and its files were not read again (remove it to have it installed anew)", r.Manager.TreeDir(), r.Manager.Lockfile())
	}
	if last, ok := r.Manager.(Finisher); ok {
		stop = last.Finish(r)
	}
	// The scripts of a tree that stays were reported when it was installed.
	r.sayScripts(!kept, previous, r.Plan.OwnScripts)
	return stop
}

// recordPlan keeps the judged lockfile as a baseline before anything is
// published: if it cannot be kept, nothing is. Whether the publication then
// ends well does not matter, since a record counts only when the lockfile on
// disk is that very one.
func (r *Run) recordPlan() *Stop {
	if stop := r.tooOld(); stop != nil {
		return stop
	}
	report := r.decision.report
	if report.GapConfirmed || report.Unjudged {
		if !report.GapConfirmed && slices.ContainsFunc(report.PrivateReview, func(item projectlane.PrivateReviewItem) bool { return item.Confirmed }) {
			r.Say("the lockfile is not recorded as judged: a private-origin review was confirmed for this command only")
		} else {
			r.Say("the lockfile is not recorded as judged: evidence was missing and you confirmed this command without it")
		}
		return nil
	}
	state := r.Storage.Dir("state")
	r.step("baseline")
	raw, err := ReadFile(r.Plan.Lockfile)
	if err == nil {
		err = projectlane.RecordBaseline(state, r.Project, r.Manager.Lockfile(), raw, projectlane.BaselineKeep)
	}
	if err != nil {
		return Missing("the judged lockfile cannot be recorded ("+err.Error()+"), so nothing was published", "fix safe's data directory ("+state+") and retry")
	}
	r.recorded = true
	// A record that began inside the window can end after it.
	return r.tooOld()
}

// bind runs the transaction. From here until its outcome is recorded a signal
// is passed to the transaction, which knows whether it can still undo.
func (r *Run) bind(request projectlane.BindRequest) projectlane.BindReport {
	r.step("bind", bindWords(request, r.Plan.LockOnly)...)
	r.checkpoint()
	r.facts.expected = append(r.facts.expected, "bind")
	r.deferred = true
	var said bytes.Buffer
	request.Project, request.StateDir, request.ChildOutput = r.Project, r.Storage.Dir("state"), &said
	request.FilesOnly = r.Plan.LockOnly
	request.Lock = projectlane.LockMode{FD: int(r.lock.Fd())}
	report := projectlane.Bind(r.ctx, request)
	r.SayText(said.String())
	r.facts.bind, _ = json.Marshal(report)
	return report
}

// bindOutcome tells what the transaction left, and stops unless the project
// holds exactly what was judged.
func (r *Run) bindOutcome(request projectlane.BindRequest, report projectlane.BindReport) *Stop {
	for _, left := range report.Recovery.Left {
		r.Say("left in the project, not removed: %s", laneredact.Text(left.Name+" ("+left.Reason+")"))
	}
	for _, kept := range report.Publication.Retained {
		r.Say("RETAINED, inspect it: %s", laneredact.Text(kept.Name+" at "+kept.Location+": "+kept.Observed))
	}
	if !report.Staging.Removed && report.Staging.Path != "" {
		r.Say("a staging directory was kept: %s", laneredact.Text(report.Staging.Path))
	}
	switch report.Outcome {
	case "published":
		if report.Reason == projectlane.ReasonKept && report.Verification != nil && report.Verification.Ok {
			return nil
		}
		if !publishedWhole(request, report, r.Plan.LockOnly) {
			return Refuse(host.Policy, "the publication reported a success it does not show; the project may hold a leftover staging directory", "rerun the command; run safe doctor if it repeats")
		}
		return nil
	case "install_failed":
		status, how := installStatus(report.Install, r.Manager.Tool())
		return Refuse(status, "the frozen installation failed ("+how+"; its own diagnostic is above) and nothing was published: the project is as it was", "fix the cause "+r.Manager.Tool()+" printed and rerun the command")
	case "verification_failed":
		var problems []string
		if report.Verification != nil {
			for _, problem := range report.Verification.Problems[:min(3, len(report.Verification.Problems))] {
				text := problem.Path + ": " + problem.Problem
				if !r.npm() && problem.Detail != "" {
					text += ", " + laneredact.Text(problem.Detail)
				}
				problems = append(problems, text)
			}
		}
		why := strings.Join(problems, "; ")
		if why == "" && report.Detail != "" {
			why = laneredact.Text(report.Detail)
		}
		reason := ""
		if why != "" {
			reason = " (" + why + ")"
		}
		if !r.npm() {
			return Refuse(host.Policy, "the installed tree differs from the judged plan"+reason+"; nothing was published: the project is as it was",
				"look at the difference it names; retry, and report it with safe doctor if it repeats")
		}
		return Refuse(host.Policy, "the installed tree differs from the judged lockfile"+reason+"; nothing was published: the project is as it was",
			"if the lockfile lists entries that no dependency of the manifest needs (a stale or hand-edited one), run "+r.Manager.Tool()+" install first to refresh it and retry; otherwise retry, and report it with safe doctor if it repeats")
	case "inputs_changed":
		var paths []string
		for _, change := range report.Changed {
			paths = append(paths, change.Path)
		}
		return Refuse(host.Policy, "a project input changed since it was judged ("+strings.Join(paths, ", ")+"); nothing was published", "retry the command")
	case "interrupted":
		return Refuse(130, "interrupted before publication; the project is as it was", "rerun the command")
	case "publication_failed":
		return Refuse(host.Policy, "publication failed and was undone as far as it could be (state "+report.Publication.State+", tree "+report.Publication.Tree+")", "inspect the project and rerun the command")
	case "install_unsettled":
		return Refuse(host.Policy, "the frozen installation's process group could not be shown to have ended; its staging directory was kept", "check for stray "+r.Manager.Tool()+" processes, then rerun the command")
	case "refused":
		return Refuse(host.Policy, "the binder refused before running anything ("+report.Reason+": "+report.Detail+")", "fix what it names and rerun the command")
	}
	return Refuse(host.Policy, "the publication ended in an unknown way ("+report.Outcome+")", "rerun install.sh and retry")
}

// publishedWhole holds a success to what it must show: a verified tree (or none
// for a lockfile alone), exactly the judged files, and nothing left over.
func publishedWhole(request projectlane.BindRequest, report projectlane.BindReport, lockOnly bool) bool {
	var wanted []string
	for _, file := range request.Publish {
		wanted = append(wanted, file.Rel)
	}
	published := slices.Clone(report.Publication.Published)
	slices.Sort(wanted)
	slices.Sort(published)
	tree := report.Verification != nil && report.Verification.Ok && len(report.Verification.Problems) == 0
	if lockOnly {
		tree = report.Verification == nil && !report.Install.Ran
	}
	return tree && report.Exit == 0 && report.Publication.State == "committed" && len(report.Publication.Retained) == 0 &&
		len(report.Changed) == 0 && slices.Equal(wanted, published)
}

func installStatus(install projectlane.InstallReport, tool string) (status int, how string) {
	if install.ExitCode != nil && *install.ExitCode >= 1 && *install.ExitCode <= 255 {
		return *install.ExitCode, fmt.Sprintf("%s exit %d", tool, *install.ExitCode)
	}
	if install.Signal == "" {
		return 1, tool + " failed"
	}
	status = 128 + int(syscall.SIGKILL)
	for sig := syscall.Signal(1); sig < 32; sig++ {
		if sig.String() == install.Signal {
			status = 128 + int(sig)
		}
	}
	return status, tool + " killed by a signal (" + install.Signal + ")"
}

// --- what a publication records ----------------------------------------------

// present reports whether the verified tree holds a named package where the
// command puts it. The same name below another workspace is no answer.
func present(graph projectlane.Graph, report projectlane.BindReport, targets []string, name, version string) bool {
	if report.Verification == nil {
		return false
	}
	if len(targets) == 0 {
		targets = []string{""}
	}
	at := func(path string) (found []projectlane.TreePresent) {
		for _, p := range report.Verification.Present {
			if p.Path == path || p.Path == "" && "node_modules/"+p.Name == path {
				found = append(found, p)
			}
		}
		return found
	}
	for _, dir := range targets {
		var entries []projectlane.TreePresent
		for _, place := range graph.Places(dir, name) {
			if entries = append(entries, at(place)...); len(entries) > 0 && graph.Nearest() {
				break
			}
		}
		if slices.ContainsFunc(entries, func(p projectlane.TreePresent) bool { return p.Name == name && p.Version == version }) {
			return true
		}
	}
	return false
}

func label(name, version string) string { return laneredact.Controls(name + "@" + version) }

// receipt is the verdict the auditor's store holds for an exact install.
func (r *Run) receipt(name, version string) string {
	entry := gate.Member(r.store("install-known.json"), "packages", r.key(name))
	if gate.Text(gate.Member(entry, "version")) != version {
		return ""
	}
	if verdict := gate.Text(gate.Member(entry, "verdict")); verdict != "" {
		return verdict
	}
	return "none"
}

// recordConfirmed records the named packages whose outcome the operator
// confirmed. That record is exported to the machines that follow this one.
func (r *Run) recordConfirmed(report projectlane.BindReport) {
	for _, item := range r.decision.report.ConfirmedRecords {
		if !present(r.decision.target, report, r.Plan.Targets, item.Name, item.Version) {
			continue
		}
		r.record(approval{item: identity{Name: item.Name, Version: item.Version}, verdict: item.Token, exit: item.GateExit})
		if r.receipt(item.Name, item.Version) == item.Token {
			r.Say("recorded %s as %s (your confirmation; exportable)", label(item.Name, item.Version), item.Token)
		} else {
			r.Say("the confirmation of %s could NOT be recorded as %s (the writer left no such receipt)", label(item.Name, item.Version), item.Token)
		}
	}
}

// recordClosures records the confirmations of packages the command did not
// name. A follower's project lane reads them for exactly those findings.
func (r *Run) recordClosures(report projectlane.BindReport) {
	for _, skipped := range r.decision.report.SkippedClosureRecords {
		r.Say("your confirmation of %s could NOT be recorded: %s; the answer stays local", label(skipped.Name, skipped.Version), laneredact.Text(skipped.Reason))
	}
	for _, item := range r.decision.report.ConfirmedClosureRecords {
		spec := label(item.Name, item.Version)
		if report.Verification == nil || !slices.ContainsFunc(report.Verification.PresentAll, func(p projectlane.TreePresent) bool { return p.Name == item.Name && p.Version == item.Version }) {
			r.Say("your confirmation of %s could NOT be recorded: the verified tree does not hold it; the answer stays local", spec)
			continue
		}
		r.record(approval{item: identity{Name: item.Name, Version: item.Version}, verdict: "CLOSURE_TTY_OVERRIDE", exit: gate.Warned, advisories: item.Advisories, wait: item.Wait, closure: true})
		var what []string
		if len(item.Advisories) > 0 {
			what = append(what, strings.Join(item.Advisories, ", "))
		}
		if item.Wait {
			what = append(what, "wait")
		}
		if r.closureHeld(item) {
			r.Say("recorded your confirmation of %s (%s) for followers' project installs only", spec, strings.Join(what, "; "))
		} else {
			r.Say("your confirmation of %s could NOT be recorded (the writer left no such record); the answer stays local", spec)
		}
	}
}

func (r *Run) closureHeld(item projectlane.ConfirmedClosureRecord) bool {
	entry := gate.Member(r.store("install-known.json"), "closure_confirmed", r.key(item.Name)+"@"+item.Version)
	if entry == nil {
		return false
	}
	held, _ := gate.Member(entry, "advisories").([]any)
	for _, id := range item.Advisories {
		if !slices.Contains(held, any(id)) {
			return false
		}
	}
	waits, _ := gate.Member(entry, "wait").(bool)
	return !item.Wait || waits
}

// auditedRoots is how many named packages of one command are audited for a
// record.
const auditedRoots = 16

// auditRoots has the auditor audit each named package that is now installed.
// That audit records the install, or does not, by its own evidence. The lane
// says what changed, and tells the operator of a finding on what it just
// installed. The command's status stays.
func (r *Run) auditRoots(report projectlane.BindReport) {
	absent, skipped := 0, 0
	var audits []installed
	for _, item := range r.decision.report.Records {
		if !present(r.decision.target, report, r.Plan.Targets, item.Name, item.Version) {
			absent++
			continue
		}
		if len(audits) == auditedRoots {
			skipped++
			continue
		}
		audits = append(audits, installed{identity: identity{Name: item.Name, Version: item.Version}, before: r.receipt(item.Name, item.Version)})
	}
	r.auditInstalled(audits)
	for _, a := range audits {
		spec, before, diagnostic, code := label(a.Name, a.Version), a.before, a.diagnostic, a.code
		after := r.receipt(a.Name, a.Version)
		if code == gate.BlockedGate || code == gate.Warned {
			what := "an adverse result"
			if code == gate.BlockedGate {
				what = "a BLOCK"
			}
			r.Say("FINDING: %s is installed, and today's audit now reports %s (exit %d); the installation is done and the command's exit is unchanged", spec, what, code)
			for _, line := range findingLines(diagnostic) {
				r.Say("FINDING: %s: %s", spec, laneredact.Text(line))
			}
		}
		switch {
		case after == before && after == "":
			r.Say("today's audit recorded nothing for %s (status %d)", spec, code)
		case after == before:
			r.Say("today's audit left the receipt of %s unchanged as %s (status %d)", spec, after, code)
		case after == "":
			r.Say("today's audit REMOVED the receipt of %s (status %d)", spec, code)
		default:
			if before == "" {
				before = "none"
			}
			r.Say("today's audit wrote the receipt of %s: %s (was %s; status %d)", spec, after, before, code)
		}
	}
	if absent > 0 {
		r.Say("%d eligible named root(s) are not among the direct packages the binder verified in the published tree, so none was audited for a record", absent)
	}
	if skipped > 0 {
		r.Say("%d more named root(s) were not audited for a record (at most %d per command)", skipped, auditedRoots)
	}
}

// installed is a named package whose install is audited: the receipt it had,
// and how the audit ended.
type installed struct {
	identity
	before     string
	diagnostic []byte
	code       int
}

// auditInstalled audits the packages, a few at once: each audit takes seconds
// and the auditor locks what it writes.
func (r *Run) auditInstalled(audits []installed) {
	score, fresh := r.Gate.Budgets()
	r.checkpoint()
	halt := r.ctx.Done()
	if r.deferred {
		halt = nil
	}
	slots := make(chan struct{}, 4)
	var all sync.WaitGroup
	for i := range audits {
		a := &audits[i]
		cmd := r.Gate.Auditor(context.Background(), "--socket-budget", fmt.Sprint(score), "--fresh-budget", fmt.Sprint(fresh), "--scratch", r.Scratch,
			"package-audit", a.Name+"@"+a.Version, "--ecosystem", r.Manager.Ecosystem(), "--gate", "install", "--op", "install")
		var said bytes.Buffer
		cmd.Stderr = &said
		slots <- struct{}{}
		all.Go(func() {
			a.code = runLimited(cmd, r.Gate.Leash(1), halt)
			a.diagnostic = said.Bytes()
			<-slots
		})
	}
	all.Wait()
	r.checkpoint()
}

func findingLines(diagnostic []byte) (lines []string) {
	for _, line := range strings.Split(string(diagnostic), "\n") {
		if len(lines) < 4 && slices.ContainsFunc([]string{"BLOCK", "WARN", "advisory", "malware", "blocklist", "critical", "Socket"}, func(word string) bool { return strings.Contains(line, word) }) {
			lines = append(lines, line)
		}
	}
	return lines
}

// logPrivate writes what a publication installed from private registries, and
// the answers that let it, to the audit logs.
func (r *Run) logPrivate() {
	report, ecosystem := r.decision.report, r.Manager.Ecosystem()
	for _, a := range report.PrivateArtifacts {
		registries := strings.Join(a.Registries, ",")
		extra := "registry=" + registries + " origin=" + a.Origin + " name=" + a.Name + " version=" + a.Version
		r.Gate.Log(ecosystem, a.Name+"@"+a.Version, "ALLOWED_VIA_PRIVATE_REGISTRY", extra)
		r.appendPrivateEvent(a, extra)
	}
	for _, item := range report.PrivateReview {
		if item.Confirmed {
			r.Gate.Log(ecosystem, item.Name+"@"+item.Version, "PRIVATE_TTY_OVERRIDE", "cause="+item.Cause)
		}
	}
	for _, item := range report.Malice {
		if item.Signal != "private_origin" || !item.Overridden {
			continue
		}
		for _, version := range item.Versions {
			r.Gate.Log(ecosystem, item.Name+"@"+version, "BLOCK_TTY_OVERRIDE", "signal=private_origin")
		}
	}
}

func (r *Run) appendPrivateEvent(a projectlane.PrivateArtifact, extra string) {
	dir := r.Gate.Host.Roots.Data + "/audit"
	line, err := json.Marshal(map[string]any{"ts": time.Now().Format("2006-01-02T15:04:05-07:00"), "event": "private_registry", "safe_version": r.Gate.Host.Version,
		"package": a.Name, "ecosystem": r.Manager.Ecosystem(), "resolved_versions": []string{a.Version}, "verdict": "PRIVATE",
		"private_registry": map[string]any{"decision": "private_registry_allow", "registry_ids": a.Registries, "origin": a.Origin, "audit_extra": extra}})
	if err != nil || os.MkdirAll(dir, 0o700) != nil {
		return
	}
	file, err := os.OpenFile(dir+"/audit-log.jsonl", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer file.Close()
	file.Write(append(line, '\n'))
}
