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
	"time"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/seam"
	"github.com/superbiche/safe/internal/strictjson"
)

// decision is what the lane holds while it judges one plan: the graphs, the
// evidence read so far, the operator's answers and the last report.
type decision struct {
	baseline, target projectlane.Graph
	difference       projectlane.Difference
	candidates       []projectlane.CooldownCandidate
	// asked are the public identities whose advisories are read.
	asked []identity

	evidence projectlane.Evidence
	releases projectlane.Releases
	socket   projectlane.SocketEvidence
	bundles  projectlane.Bundles
	// late is set while the evidence an established block puts off is unread.
	late bool

	answers answers
	// readAt is when the first evidence was asked for.
	readAt time.Time
	// declined is what the refusal says after a no at the terminal.
	declined, declinedTodo string
	unread                 bool

	report projectlane.Report
	// refused are the versions the command is refused for, with those that
	// pass in their place.
	refused []projectlane.Refused
}

// judge reads the evidence about the plan and decides. It returns nil when the
// plan may be published, after the operator's answers when they are there to
// give some.
func (r *Run) judge() *Stop {
	d := &decision{}
	r.decision = d
	r.step("compare")
	r.checkpoint()
	if stop := r.compare(d); stop != nil {
		return stop
	}
	// From the first question to a service on, no refusal can be answered with
	// the one-shot route: the lane may hold findings then.
	r.judging = true
	d.readAt = time.Now()
	if _, said := r.readAdvisories(d); said != "" {
		r.Say("%s: advisory coverage and the blocklist were not read", said)
	}
	d.socket = r.readSocketCache(d.target)
	// A block that the advisories, the blocklist or the cache establish ends
	// the command before the registry is asked for anything.
	d.late = true
	d.releases = r.unreadReleases(d, projectlane.ReadingSkipped, "not read: an established block ends the command first")
	d.bundles = projectlane.Bundles{SchemaVersion: projectlane.BundlesSchema, Skipped: true, Members: []projectlane.BundledMember{}}
	r.decide(d)
	if d.report.Outcome.Exit != host.Blocked {
		if stop := r.readLate(d); stop != nil {
			return stop
		}
		r.decide(d)
	}
	if err := whole(d.report); err != nil {
		return Missing("the decision returned an incomplete or inconsistent report", "rerun install.sh and retry")
	}
	r.facts.decided = true
	r.revoke(d)
	if gap := r.onlyGaps(d); gap != "" {
		return r.OneShot("nothing is new over the committed lockfile, and evidence about it could not be read (" + gap + ")")
	}
	r.sayReport(d)
	if stop := r.sayDisk(d); stop != nil {
		return stop
	}
	if d.report.Outcome.Exit != 0 && !r.Plan.DryRun && r.Gate.Host.OperatorTerminal() {
		clear, stop := r.settle(d)
		if stop != nil {
			return stop
		}
		if clear {
			r.Say("every class left was resolved at your terminal; the decision is clear")
		}
	}
	if d.report.Outcome.Exit != 0 {
		stake, todo := r.outcomeText(d.report)
		todo = r.offer(d, todo)
		if d.declined != "" {
			stake, todo = d.declined, d.declinedTodo
		}
		code := d.report.Outcome.Exit
		if d.unread {
			code = host.Operator
		}
		return Refuse(code, stake, todo)
	}
	r.step("admit")
	if stop := r.Manager.Admit(r); stop != nil {
		return stop
	}
	return nil
}

// onlyGaps is the first missing piece of evidence when nothing else stops a
// command that introduces nothing and that the ordinary gate may keep. Missing
// evidence is the last class of a decision: no finding is behind it.
func (r *Run) onlyGaps(d *decision) string {
	report := d.report
	nothingNew := r.base.Kind == "committed" && len(d.difference.Introduced) == 0
	if !r.Plan.Fallback || !r.Plan.Unchanged || !nothingNew || report.Outcome.Class != projectlane.ClassMissingEvidence || len(report.Coverage) == 0 {
		return ""
	}
	return report.Coverage[0].Gap
}

// compare reads the two graphs and what must be asked about them.
func (r *Run) compare(d *decision) *Stop {
	hosts, stop := r.Hosts()
	if stop != nil {
		return stop
	}
	target, err := r.Manager.Graph(r, r.Plan.Lockfile, hosts)
	if err != nil {
		return Broken("the projected lockfile cannot be analysed", "retry after repairing the project")
	}
	d.target = target
	if r.base.File != "" {
		if d.baseline, err = r.Manager.Graph(r, r.base.File, hosts); err != nil {
			return r.base.Refuse("the "+r.base.Kind+" baseline lockfile cannot be read, so what the command introduces cannot be told", "repair the lockfile and retry")
		}
	}
	d.difference = projectlane.Diff(d.baseline, d.target)
	d.candidates = projectlane.CooldownCandidates(d.difference, d.target)
	d.asked = slices.Concat(d.baseline.Identities(), d.target.Identities(), d.target.Branches())
	slices.SortFunc(d.asked, byIdentity)
	d.asked = slices.Compact(d.asked)
	for _, id := range d.asked {
		if !r.Manager.Exact(id.Version) {
			return r.Unsupported("a package in the evidence request whose version is not an exact version").As(CommandForm)
		}
	}
	return r.keepPrivate(d)
}

// keepPrivate is the last check before a public service is asked anything: no
// name of the requests may be one the operator registered as private. The
// graph already keeps them out, so a hit is a defect of the lane.
func (r *Run) keepPrivate(d *decision) *Stop {
	view, stop := r.Private()
	if stop != nil {
		return stop
	}
	names := make([]string, 0, len(d.asked)+len(d.candidates))
	for _, id := range d.asked {
		names = append(names, id.Name)
	}
	for _, candidate := range d.candidates {
		names = append(names, candidate.Name)
	}
	const report = "rerun install.sh and report this defect; nothing was sent to public services"
	for _, name := range names {
		if strings.ContainsAny(name, "\r\n") {
			return Broken("a public evidence request carries a name that cannot be checked against the private-registry store", report)
		}
		for _, spelled := range []string{name, strings.ToLower(name)} {
			if view.Match(r.Manager.Ecosystem(), spelled).Lane != "none" {
				return Broken("private name "+name+" reached the public evidence request", report)
			}
		}
	}
	return nil
}

// readAdvisories asks the auditor for the advisories and the blocklist. A
// reader that fails leaves the coverage missing and does not end the command:
// what is already known is still judged first. The failure is given for the
// report and for people.
func (r *Run) readAdvisories(d *decision) (why, said string) {
	names := map[string]bool{}
	for _, o := range d.target.Occurrences {
		names[o.Name] = true
		if o.Alias != "" {
			names[o.Alias] = true
		}
		if o.PrivateName != "" {
			names[o.PrivateName] = true
		}
	}
	if d.evidence, why, said = r.askAdvisories(d.asked, sortedKeys(names), advisoryLimit); why == "" {
		return "", ""
	}
	d.evidence = projectlane.Evidence{SchemaVersion: projectlane.EvidenceSchema, Policy: projectlane.Policy{BlockSeverities: []string{"critical"}},
		Identities: []projectlane.IdentityEvidence{}, Blocklist: []projectlane.BlocklistHit{}}
	for _, id := range d.asked {
		d.evidence.Identities = append(d.evidence.Identities, projectlane.IdentityEvidence{Name: id.Name, Version: id.Version, Coverage: "missing", Gap: why})
	}
	if len(names) > 0 {
		d.evidence.Unread = why
	}
	return why, said
}

// askAdvisories reads the advisories of the identities and the blocklist on the
// names. A failure is given in two forms: for the report, and for people.
func (r *Run) askAdvisories(ids []identity, names []string, limit time.Duration) (evidence projectlane.Evidence, why, said string) {
	request := struct {
		Packages       []identity `json:"packages"`
		BlocklistNames []string   `json:"blocklist_names"`
	}{nonNil(ids), nonNil(names)}
	raw, _ := json.Marshal(request)
	args := []string{"scanner-batch", "--evidence", "--state-dir", r.Storage.Dir("state")}
	if eco := r.Manager.Ecosystem(); eco != "npm" {
		// The ecosystem goes first: an auditor that does not know the option
		// then answers nothing readable, never npm's advisories.
		args = slices.Insert(args, 1, "--ecosystem", eco)
	}
	cmd := r.Gate.Auditor(context.Background(), args...)
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout = bytes.NewReader(raw), &out
	if code := r.bounded(cmd, limit); code != 0 {
		return evidence, fmt.Sprintf("the advisory reader exited %d", code), fmt.Sprintf("the advisory reader failed (exit %d)", code)
	}
	evidence, err := projectlane.ReadEvidence(out.Bytes())
	if err != nil {
		return evidence, "the advisory reader answered something unreadable", "the advisory reader answered something unreadable"
	}
	return evidence, "", ""
}

// advisoryLimit is far above the reading of the largest graph measured. The
// reader has its own limits; this one ends a reader that escaped them.
const advisoryLimit = 30 * time.Minute

// readLate reads what a block would have made useless: the publish times, the
// Socket results and the archives of the bundles.
func (r *Run) readLate(d *decision) *Stop {
	if r.Policy.CooldownDays != 0 && len(d.candidates) > 0 {
		r.step("releases")
	}
	// The registry and the auditor are asked side by side.
	published := make(chan projectlane.Releases, 1)
	go func() { published <- r.readReleases(d) }()
	tied, untied := Tie(d.target, r.Plan.Roots, r.Plan.Targets)
	asked := append(introducedIdentities(d), tied...)
	slices.SortFunc(asked, byIdentity)
	d.socket.Roots, d.socket.Introduced, d.socket.Untied = []projectlane.SocketRoot{}, nil, untied
	for _, row := range r.readScores(slices.Compact(asked)) {
		if slices.Contains(tied, identity{Name: row.Name, Version: row.Version}) {
			d.socket.Roots = append(d.socket.Roots, row)
		} else {
			d.socket.Introduced = append(d.socket.Introduced, row)
		}
	}
	d.releases = <-published
	r.checkpoint()
	var err error
	if d.bundles, err = r.readBundles(d.target); err != nil {
		return Broken("what the lockfile says is bundled cannot be compared with the tarballs", "rerun install.sh and retry")
	}
	r.checkpoint()
	d.late = false
	return nil
}

// releasesLimit bounds all the publish times of a command together. A reading
// still waiting then is missing evidence.
const releasesLimit = 5 * time.Minute

func (r *Run) isRoot(name, version string) bool {
	return slices.Contains(r.Plan.Roots, projectlane.NamedRoot{Name: name, Version: version})
}

// unreadReleases is a reading that was not made, or that failed.
func (r *Run) unreadReleases(d *decision, status, gap string) projectlane.Releases {
	doc := projectlane.Releases{SchemaVersion: projectlane.ReleasesSchema, Now: time.Now().UTC().Format(time.RFC3339Nano), Policy: r.Policy, Identities: []projectlane.ReleaseReading{}}
	if r.Policy.CooldownDays == 0 {
		return doc
	}
	for _, c := range uniqueCandidates(d.candidates) {
		doc.Identities = append(doc.Identities, projectlane.ReleaseReading{Name: c.Name, Version: c.Version, Host: c.Host, Root: r.isRoot(c.Name, c.Version), Status: status, Gap: gap})
	}
	return doc
}

func uniqueCandidates(all []projectlane.CooldownCandidate) []projectlane.CooldownCandidate {
	seen, out := map[identity]bool{}, []projectlane.CooldownCandidate{}
	for _, c := range all {
		if !seen[c.Identity] {
			seen[c.Identity] = true
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b projectlane.CooldownCandidate) int {
		return strings.Compare(a.Name+"\x00"+a.Version, b.Name+"\x00"+b.Version)
	})
	return out
}

// longPublished stands for a registry in a suite whose case is about something
// else than the cooldown.
func longPublished(_ context.Context, queries []releases.Query) (results []releases.Result) {
	for _, query := range queries {
		results = append(results, releases.Result{Query: query, OK: true, Published: time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)})
	}
	return results
}

// RegistryReader reads the records of the manager's registry, with the publish
// times safe keeps. A manager can use it for what else a record says.
func (r *Run) RegistryReader() *releases.Reader {
	reader := &releases.Reader{Parallel: 8, Registry: r.Manager.Releases(), Cache: projectlane.PublishCache{StateDir: r.Storage.Dir("state")}}
	if base, ok := seam.Value("releases_base"); ok {
		reader.BaseFor = func(string) string { return base }
	}
	return reader
}

func (r *Run) readReleases(d *decision) projectlane.Releases {
	doc := r.unreadReleases(d, projectlane.ReadingMissing, "the publish time could not be read")
	if len(doc.Identities) == 0 {
		return doc
	}
	ctx, cancel := context.WithTimeout(r.ctx, releasesLimit)
	defer cancel()
	reader := r.RegistryReader()
	queries := make([]releases.Query, len(doc.Identities))
	for i, item := range doc.Identities {
		queries[i] = releases.Query{Name: item.Name, Version: item.Version, Host: item.Host}
	}
	read := map[identity]releases.Result{}
	results := reader.Read
	if _, ok := seam.Value("releases_old"); ok {
		results = longPublished
	}
	for _, result := range results(ctx, queries) {
		read[identity{Name: result.Name, Version: result.Version}] = result
	}
	for i := range doc.Identities {
		item := &doc.Identities[i]
		result, ok := read[identity{Name: item.Name, Version: item.Version}]
		switch {
		case ok && result.OK:
			item.Status, item.Gap, item.Published = projectlane.ReadingRead, "", result.Published.UTC().Format(time.RFC3339Nano)
			if result.Bounded {
				item.Status = projectlane.ReadingBounded
			}
		case strings.TrimSpace(result.Failure) != "":
			item.Gap = oneLine(strings.TrimSpace(result.Failure))
		}
	}
	doc.Now = time.Now().UTC().Format(time.RFC3339Nano)
	return doc
}

// readBundles compares what the lockfile says is bundled with the archives
// that carry it. The advisories and the blocklist read those entries as the
// lockfile states them.
func (r *Run) readBundles(target projectlane.Graph) (projectlane.Bundles, error) {
	covers := projectlane.ListBundleCovers(target).Covers
	dir := r.Scratch + "/bundles"
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return projectlane.Bundles{}, err
	}
	for _, cover := range covers {
		into := dir + "/" + cover.ID
		if err := os.Mkdir(into, 0o700); err != nil && !os.IsExist(err) {
			return projectlane.Bundles{}, err
		}
		r.Manager.Fetch(r, cover.Name, cover.Version, into)
		r.checkpoint()
	}
	return projectlane.ReadBundles(target, dir), nil
}

// decide makes the decision with the evidence and the answers so far.
func (r *Run) decide(d *decision) { d.report = r.accepted(r.input(d)) }

func (r *Run) input(d *decision) projectlane.Input {
	in := projectlane.Input{Baseline: d.baseline, HasBaseline: r.base.File != "", Target: d.target, Evidence: d.evidence,
		Releases: &d.releases, Socket: &d.socket, Bundles: &d.bundles, Confirmations: d.answers.confirmations()}
	in.Evidence.Answered = in.Confirmations.Answered
	return in
}

// accepted decides, then decides again with the operator's standing
// acceptances for what the first decision left at stake.
func (r *Run) accepted(in projectlane.Input) projectlane.Report {
	report := projectlane.Decide(in)
	if len(report.Wanted) == 0 {
		return report
	}
	acceptances, why := r.acceptances(report.Wanted)
	if why != "" {
		r.Say("the standing acceptances could not be read (%s); none applies", why)
		return report
	}
	in.Evidence.Acceptances = acceptances
	return projectlane.Decide(in)
}

// acceptances reads what the operator already accepted of the artifacts at
// stake, through the auditor, which knows the stores and what each one covers.
func (r *Run) acceptances(wanted []projectlane.WantedAcceptance) ([]projectlane.Acceptance, string) {
	raw, code := r.storeCall("lane-acceptances", map[string]any{"candidates": wanted})
	if code != 0 {
		return nil, fmt.Sprintf("the reader exited %d", code)
	}
	read, err := projectlane.ReadAcceptances(raw)
	if err != nil {
		return nil, "the decision could not read them"
	}
	return read, ""
}

func (r *Run) storeCall(entry string, request map[string]any) (out []byte, code int) {
	if eco := r.Manager.Ecosystem(); eco != "npm" {
		request["ecosystem"] = eco
	}
	raw, _ := json.Marshal(request)
	cmd := r.Gate.Auditor(context.Background(), entry)
	var said bytes.Buffer
	cmd.Stdin, cmd.Stdout = bytes.NewReader(raw), &said
	code = r.bounded(cmd, r.Gate.AtLeast(localReading))
	return said.Bytes(), code
}

// revoke removes the receipts this decision's evidence supersedes. It only
// removes, whatever the end of the command.
func (r *Run) revoke(d *decision) {
	if len(d.report.Adverse) == 0 {
		return
	}
	raw, code := r.storeCall("lane-revoke", map[string]any{"identities": d.report.Adverse})
	var answer struct {
		Revoked *[]identity `json:"revoked"`
	}
	if code != 0 || strictjson.RejectRepeatedMembers(raw) != nil || json.Unmarshal(raw, &answer) != nil || answer.Revoked == nil {
		r.Say("receipts this command's evidence supersedes could not be revoked (status %d); they may still be exported", code)
		return
	}
	for _, id := range *answer.Revoked {
		r.Say("the receipt of %s was revoked: this command's evidence supersedes it", named(id.Name, id.Version))
	}
}

// window is how old the evidence may be when it is used after questions.
func (r *Run) window() time.Duration { return time.Duration(evidenceWindow(r.Config)) * time.Second }

// tooOld stops a command whose operator answered long after the evidence was
// read.
func (r *Run) tooOld() *Stop {
	d := r.decision
	age := time.Since(d.readAt)
	if !d.answers.asked || age < r.window() {
		return nil
	}
	return Refuse(host.Operator, fmt.Sprintf("the evidence read for this command is %d minute(s) old, older than the %d minutes the lane decides on", int(age.Minutes()), int(r.window().Minutes())),
		"rerun the command: what you accepted is recorded, so it asks nothing again")
}

func nonNil[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// whole holds a report to what the lane relies on. The decision is made in
// this process, so a report that fails here is a defect, and the lane then
// stops rather than publish on it.
func whole(report projectlane.Report) error {
	o := report.Outcome
	switch {
	case (o.Status == "clear") != (o.Exit == 0):
		return fmt.Errorf("the outcome %q does not go with exit %d", o.Status, o.Exit)
	case o.Exit != 0 && o.Exit != host.Policy && o.Exit != host.Operator && o.Exit != host.Blocked:
		return fmt.Errorf("the exit %d is not one of the lane's", o.Exit)
	case report.Cooldown == nil || report.Socket == nil || report.Bundles == nil:
		return fmt.Errorf("a part of the evidence was not judged")
	}
	if o.Exit != 0 {
		return nil
	}
	// A clear decision leaves nothing at stake anywhere, and rests on no
	// reading that was put off.
	confirmed := report.GapConfirmed
	switch {
	case !report.Bindability.Bound, report.Baseline.Source != "graph" && report.Baseline.Source != "empty",
		report.Cooldown.Skipped > 0, report.Bundles.Skipped > 0, report.Bundles.Refused > 0,
		!confirmed && (len(report.Coverage) > 0 || len(report.Cooldown.Missing) > 0 || report.Bundles.Unread > 0),
		slices.ContainsFunc(report.Classes, func(c projectlane.ClassOutcome) bool { return c.Outstanding > 0 }),
		slices.ContainsFunc(report.Malice, func(m projectlane.MaliceItem) bool { return !m.Overridden }),
		slices.ContainsFunc(report.Cooldown.Waits, func(w projectlane.CooldownWait) bool { return !w.Cleared }),
		slices.ContainsFunc(report.Advisories.Introduced, func(a projectlane.IntroducedAdvice) bool { return a.Class != "below_high" && !a.Cleared }):
		return fmt.Errorf("a clear decision leaves something at stake")
	}
	have := make([]string, 0, len(report.Classes))
	for _, c := range report.Classes {
		if c.Class != "private_origin_review" {
			have = append(have, c.Class)
		}
	}
	slices.Sort(have)
	if !slices.Equal(have, []string{"adverse_advisory", "blocking_advisory", "malice", "missing_evidence", "socket_root", "wait"}) {
		return fmt.Errorf("a clear decision did not judge every class")
	}
	return nil
}
