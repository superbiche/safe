//go:build linux

package lane

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// Each class a decision leaves at stake is settled at the operator's terminal,
// in the decision's own order, and only there: an agent session, a dry run and
// a pipe are never asked. The lane asks about the first class, keeps the
// answer and decides again, until the decision is clear or the operator says
// no. An answer clears its own class for this command. What the operator
// accepted of an exact artifact is also recorded when it is given, so that the
// next command does not ask again. An answer that could not be read accepts
// nothing and ends the command.

// answers are what the operator said during this command.
type answers struct {
	malice, private []identity
	gap             bool
	recorded        []projectlane.Answered
	// asked is set by the first question.
	asked bool
}

func (a answers) confirmations() projectlane.Confirmations {
	return projectlane.Confirmations{SchemaVersion: projectlane.ConfirmationsSchema, Malice: nonNil(a.malice), EvidenceGap: a.gap,
		Socket: []identity{}, PrivateReview: a.private, Answered: nonNil(a.recorded)}
}

type reply = gate.Reply

const (
	unanswered = gate.Unanswered
	yes        = gate.Yes
	grant      = gate.Grant
)

// ask puts one question of the gate or of the lane. A signal ends the lane
// while the question is still open.
func (r *Run) ask(format string, args ...any) reply {
	return r.asking(func() reply { return r.Gate.Ask(format, args...) })
}

func (r *Run) asking(question func() reply) reply {
	if r.decision != nil {
		r.decision.answers.asked = true
	}
	answered := make(chan reply, 1)
	go func() { answered <- question() }()
	select {
	case got := <-answered:
		return got
	case <-r.ctx.Done():
		r.checkpoint()
		return unanswered
	}
}

const unreadAnswer = "no answer could be read from your terminal (end of input)"

// decline ends the questions: what the operator said no to, or that nothing
// could be read. It returns false, so that a question can end with it.
func (d *decision) decline(got reply, stake, todo string) bool {
	if got == unanswered {
		d.unread = true
		stake, todo = unreadAnswer+", so nothing was accepted or recorded", "run the command again at a terminal"
		if len(d.answers.recorded) > 0 {
			// What stands is said: the earlier answers were recorded when given.
			stake = unreadAnswer + " at this prompt, so it accepted and recorded nothing"
			todo = "the answers you gave before it stand, recorded when given; run the command again at a terminal"
		}
	}
	d.declined, d.declinedTodo = laneredact.Text(stake), laneredact.Text(todo)
	return false
}

// settle asks about every class left. clear is false when the operator said no
// or when an answer changed nothing.
func (r *Run) settle(d *decision) (clear bool, stop *Stop) {
	// Two decisions in a row that leave the same at stake end the questions: a
	// loop would hold the project.
	for previous := ""; ; {
		if d.report.Outcome.Status == "clear" {
			return true, nil
		}
		state, _ := json.Marshal([]any{d.report.Outcome, d.report.Outstanding})
		if string(state) == previous {
			d.declined = "the answer given was not recorded, so the decision is unchanged and nothing more can be asked"
			d.declinedTodo = "check the operator's stores and run the command again"
			return false, nil
		}
		previous = string(state)
		class := d.report.Outcome.Class
		question := r.question(class)
		if d.report.Outcome.Status == "unbound" || question == nil {
			return false, nil
		}
		accepted := question(d)
		ended := "accepted"
		switch {
		case d.unread:
			ended = "unread"
		case !accepted:
			ended = "declined"
		}
		fmt.Fprintf(&r.facts.prompts, "%s\t%s\n", class, ended)
		if !accepted {
			return false, nil
		}
		if d.late {
			// A block ended the reading of the evidence early, and the operator
			// answered it: the classes after it need the rest.
			if stop := r.readLate(d); stop != nil {
				return false, stop
			}
		}
		r.decide(d)
		if err := whole(d.report); err != nil {
			r.Say("the decision could not be made again after your answer; nothing was installed")
			return false, Refuse(host.Operator, "the decision could not be made again after your answer", "rerun install.sh or run safe doctor, then retry")
		}
		r.revoke(d)
	}
}

func (r *Run) question(class string) func(*decision) bool {
	switch class {
	case "malice":
		return r.askMalice
	case "blocking_advisory":
		return r.askBlocking
	case "adverse_advisory", "wait":
		return func(d *decision) bool { return r.askAdverse(d, class) }
	case "private_origin_review":
		return r.askPrivate
	case "missing_evidence":
		return r.askGap
	}
	return nil
}

func (d *decision) items(class string) []projectlane.OutstandingItem {
	for _, c := range d.report.Outstanding {
		if c.Class == class {
			return c.Items
		}
	}
	return nil
}

func named(name, version string) string { return laneredact.Text(name + "@" + version) }

func idOf(item projectlane.OutstandingItem) identity {
	return identity{Name: item.Name, Version: item.Version}
}

// blockOf is the document the question of a block reads.
func (r *Run) blockOf(item projectlane.OutstandingItem, class, detail string) gate.Document {
	doc := gate.Document{Package: item.Name, Versions: []string{item.Version}}
	doc.Block.Class, doc.Block.Detail, doc.Block.Advisories = class, detail, item.Advisories
	return doc
}

// askMalice takes one typed override per artifact, with every signal shown.
// It holds for this command and is never recorded.
func (r *Run) askMalice(d *decision) bool {
	h := r.Gate.Host
	for _, item := range d.items("malice") {
		label, detail, class := named(item.Name, item.Version), laneredact.Text(item.Detail), "malware"
		switch item.Signal {
		case "blocklist":
			class = "blocklist"
		case "private_origin":
			class = "private"
		}
		if class == "private" {
			h.Printf("safe: %s: %s\nsafe: typing the override installs a public namesake of a private name on which NO public evidence (advisories, Socket, publish dates) is read; this override is for this command only, never recorded and never exported.\n", label, detail)
		} else {
			h.Printf("safe: %s carries: %s\n", label, detail)
			if pages := malwarePages(item.Signals); pages != "" {
				h.Printf("safe: %s: advisory %s\n", label, laneredact.Text(pages))
			}
			if page := socketPage(r.Manager.Ecosystem(), item.Name, item.Version); page != "" && slices.ContainsFunc(item.Signals, func(s string) bool { return strings.HasPrefix(s, "socket_block") }) {
				h.Printf("safe: %s: Socket's page %s\n", label, page)
			}
		}
		r.sayExtraneous(d, item)
		got := r.asking(func() reply { return r.Gate.ConfirmBlock(r.Manager.Ecosystem(), r.blockOf(item, class, detail)) })
		if got != yes {
			return d.decline(got, "no override was typed for "+label, "the command is not installed")
		}
		d.answers.malice = append(d.answers.malice, idOf(item))
		h.Errorf("safe: %s: malice overridden for this command by your typed answer; nothing is recorded", label)
	}
	return true
}

func malwarePages(signals []string) string {
	var pages []string
	for _, signal := range signals {
		if id, ok := strings.CutPrefix(signal, "malware_record: "); ok && advisoryPage(id) != "" {
			pages = append(pages, id+": "+advisoryPage(id))
		}
	}
	return strings.Join(pages, "; ")
}

// askBlocking takes the name and version of each artifact that carries a
// blocking advisory, and records the acceptance.
func (r *Run) askBlocking(d *decision) bool {
	for _, item := range d.items("blocking_advisory") {
		label := named(item.Name, item.Version)
		ecosystem := r.Manager.Ecosystem()
		if item.Mixed {
			// A block that is also malice is never recorded, so the question does
			// not offer it: no store holds grants under this name.
			ecosystem = "mixed"
		}
		r.sayExtraneous(d, item)
		got := r.asking(func() reply { return r.Gate.ConfirmBlock(ecosystem, r.blockOf(item, "advisory", "")) })
		if got != yes && got != grant {
			return d.decline(got, "no override was typed for "+label, "details: safe explain")
		}
		r.approve(approval{item: idOf(item), verdict: "BLOCK_TTY_OVERRIDE", exit: gate.BlockedGate, advisories: item.Advisories, block: true, dependency: !item.Root})
		d.answers.recorded = append(d.answers.recorded, projectlane.Answered{Name: item.Name, Version: item.Version, Class: "blocking_advisory"})
		if got == grant {
			r.grant(idOf(item), "advisory override on the host-allow entry", "--accept-block")
		}
	}
	return true
}

// askAdverse shows every artifact of the class at once, and one answer covers
// them all.
func (r *Run) askAdverse(d *decision, class string) bool {
	h, items := r.Gate.Host, d.items(class)
	what := "high-severity advisories"
	if class == "wait" {
		what = "a version inside the cooldown"
	}
	h.Printf("safe: the command introduces %s — %d artifact(s):\n", what, len(items))
	for _, item := range items {
		line := "  " + item.Name + "@" + item.Version
		if len(item.Advisories) > 0 {
			line += " — " + strings.Join(item.Advisories, ", ")
		}
		if len(item.Carried) > 0 {
			line += " (the advisory is in its bundled member " + strings.Join(item.Carried, ", ") + ")"
		}
		if item.Detail != "" {
			line += " — " + item.Detail
		}
		h.Printf("%s\n", laneredact.Text(line+r.extraneousNote(d.report, item.Name, item.Version)))
	}
	if slices.ContainsFunc(items, func(item projectlane.OutstandingItem) bool { return !item.Root }) {
		h.Printf("safe: project lane: an answer for a dependency this command did not name is shared with install peers when given and recorded for signed export after an eligible install. It covers only these advisories or this wait, never installation by name\n")
	}
	got := r.asking(func() reply {
		return r.Gate.ConfirmWarn(fmt.Sprintf("these %d artifact(s)", len(items)), r.Manager.Ecosystem())
	})
	if got != yes && got != grant {
		return d.decline(got, "you declined the override of the listed artifact(s)", "details: safe explain")
	}
	for _, item := range items {
		r.approve(approval{item: idOf(item), verdict: "TOLERATED_WARN_TTY_OVERRIDE", exit: gate.Tolerated, advisories: item.Advisories, dependency: !item.Root, wait: class == "wait"})
		d.answers.recorded = append(d.answers.recorded, projectlane.Answered{Name: item.Name, Version: item.Version, Class: class, Token: "WARN_TTY_OVERRIDE", Advisories: item.Advisories})
		if got == grant {
			r.grant(idOf(item), "host-allow grant")
		}
	}
	return true
}

// askGap goes on without evidence that could not be read. It records nothing,
// and the lockfile is not recorded as judged.
func (r *Run) askGap(d *decision) bool {
	h := r.Gate.Host
	h.Printf("safe: evidence is missing for the command (%d gap(s)):\n", len(d.report.Coverage))
	for _, gap := range d.report.Coverage {
		line := "  "
		if gap.Name != "" {
			line += gap.Name + "@" + gap.Version + ": "
		}
		h.Printf("%s\n", laneredact.Text(line+gap.Gap+r.extraneousNote(d.report, gap.Name, gap.Version)))
	}
	why := "audit-infrastructure breakage, NOT a package finding"
	missing, todo := "evidence is missing (audit-infrastructure breakage, not a package finding)", "fix connectivity or run safe doctor, then retry"
	if !slices.ContainsFunc(d.report.Coverage, func(gap projectlane.CoverageGap) bool { return gap.Cause != projectlane.GapUnattested }) {
		why = "no public record speaks for the packages above, so nothing was read about them"
		missing, todo = "no public record speaks for what the command brings", "take it from a release of the public registry, or run the command again and accept it"
	}
	got := r.ask("safe: what this command introduces cannot be fully judged — %s.\n"+
		"safe: proceeding installs what could not be judged WITHOUT that judgement, for this command only; nothing is recorded, and the lockfile is not recorded as judged.\n"+
		"safe: proceed with missing evidence? [y/N] ", why)
	if got != yes {
		return d.decline(got, missing+" and you declined to proceed without it", todo)
	}
	d.answers.gap = true
	return true
}

// askPrivate confirms once each artifact whose private origin is ambiguous.
// It is never recorded and never exported.
func (r *Run) askPrivate(d *decision) bool {
	for _, item := range d.items("private_origin_review") {
		label := named(item.Name, item.Version)
		r.sayExtraneous(d, item)
		got := r.ask("safe: %s: %s.\n"+
			"safe: proceeding installs %s for this command only; nothing is recorded and no install allowance is exported (resolve conflicting registrations with safe run private-registry list / remove).\n"+
			"safe: install %s once anyway? [y/N] ", label, laneredact.Text(item.Detail), label, label)
		if got != yes {
			return d.decline(got, "private-registry decision for "+label+" was declined", "resolve the conflict via safe run private-registry list / remove or retry at a terminal")
		}
		d.answers.private = append(d.answers.private, idOf(item))
	}
	return true
}

// --- what an answer records --------------------------------------------------

// ordinarySource is the auditor's word for the public registry a package
// manager uses when nothing names another one.
const ordinarySource = "implicit-default"

// approval is one acceptance of an exact artifact.
type approval struct {
	item       identity
	verdict    string
	exit       int
	advisories []string
	block      bool
	// dependency: the command did not name the artifact, so the acceptance
	// covers these advisories or this wait and never an install by name.
	dependency, wait bool
	// closure records the confirmation of a dependency for the machines that
	// follow this one, after the publication.
	closure bool
}

func (a approval) document(ecosystem string) map[string]any {
	doc := map[string]any{"ecosystem": ecosystem, "package": a.item.Name, "resolved_versions": []string{a.item.Version},
		"gate_exit": a.exit, "source_identity": ordinarySource, "warn_causes": []string{}}
	covers := map[string]any{"advisories": nonNil(a.advisories), "wait": a.wait}
	switch {
	case a.closure:
		doc["closure"] = covers
	case a.dependency:
		doc["approval_scope"] = "closure"
		if !a.block {
			doc["closure"] = covers
		}
	}
	if a.block {
		doc["block"] = map[string]any{"class": "advisory", "advisories": nonNil(a.advisories)}
	}
	return doc
}

// record hands an acceptance to the auditor, the only writer of its store.
func (r *Run) record(a approval) {
	raw, err := json.Marshal(a.document(r.Manager.Ecosystem()))
	if err != nil {
		return
	}
	file, err := os.CreateTemp(r.Scratch, "acceptance-")
	if err != nil {
		return
	}
	defer file.Close()
	if _, err := file.Write(raw); err != nil {
		return
	}
	result := &gate.AuditResult{Exit: a.exit, File: file.Name()}
	result.Source = ordinarySource
	r.Gate.MarkInstalled(a.item.Name+"@"+a.item.Version, r.Manager.Ecosystem(), result, a.verdict)
}

// approve records an acceptance when it is given and checks that the store
// holds it.
func (r *Run) approve(a approval) bool {
	r.record(a)
	if r.approved(a.item) {
		return true
	}
	r.Say("the acceptance of %s could not be recorded (the writer reported no approval)", named(a.item.Name, a.item.Version))
	return false
}

func (r *Run) approved(id identity) bool {
	approvals, _ := gate.Member(r.store("install-known.json"), "approvals", r.key(id.Name)).([]any)
	return slices.ContainsFunc(approvals, func(entry any) bool {
		return gate.Text(gate.Member(entry, "version")) == id.Version && gate.Text(gate.Member(entry, "source")) == ordinarySource
	})
}

// pinned: the operator let this version run on the host.
func (r *Run) pinned(id identity) bool {
	return gate.Text(gate.Member(r.store("host-allow.json"), "packages", id.Name, "version")) == id.Version
}

func (r *Run) key(name string) string {
	eco, _ := projectlane.EcosystemOf(r.Manager.Ecosystem())
	return eco.Receipts + ":" + name
}

// store reads one of the operator's stores. One that cannot be read holds
// nothing.
func (r *Run) store(name string) any {
	raw, err := jsonfile.ReadRegular(r.Gate.Store(name))
	if err != nil {
		return nil
	}
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	return doc
}

// grant records a standing host-allow entry. safe-run audits the package again
// and asks once more: the entry also lets it run on the host. The acceptance
// already given stands whatever happens here.
func (r *Run) grant(id identity, what string, options ...string) {
	spec := id.Name + "@" + id.Version
	if runner := r.Gate.Host.Dir + "/safe-run"; !host.Executable(runner) {
		r.Say("safe-run is not installed beside the dispatcher (%s); the %s of %s was NOT recorded", runner, what, laneredact.Text(spec))
		return
	}
	cmd := r.Gate.Host.Sibling(r.ctx, "safe-run", append([]string{"host-allow", "add", spec}, options...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r.Gate.Host.Stdin, r.Gate.Host.Stdout, r.Gate.Host.Stderr
	// It asks at the terminal, so it stays in the terminal's process group: a
	// signal then ends its whole tree by name.
	cmd.Cancel = func() error { return killTree(cmd.Process.Pid) }
	err := cmd.Run()
	r.checkpoint()
	if err == nil && r.pinned(id) {
		r.Say("the %s of %s was recorded", what, laneredact.Text(spec))
	} else {
		r.Say("the %s of %s was NOT recorded", what, laneredact.Text(spec))
	}
}
