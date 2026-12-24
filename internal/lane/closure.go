//go:build linux

package lane

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
	"github.com/superbiche/safe/internal/projectlane"
)

// A command that installs outside any project (npm install -g, a tool of mise)
// keeps no lockfile. The ordinary gate audits the packages it names, and the
// manager then resolves what they need on its own. Closure has the manager
// resolve that once before, in scratch, and looks for malice in the result.
//
// The manager resolves again when it installs. It can take another version of
// a dependency when one was published in between, when a version that is already
// installed there satisfies the range, or when the program that starts it adds
// settings of its own. So a plan is a reading of what the registry offers now,
// not a promise of what is installed.

// closureLimit bounds the plan and its reading together. An installation waits
// for them, and goes on without them.
const closureLimit = 2 * time.Minute

// Closure judges, for malice alone, what the packages of a command bring with
// them. command is how messages name it. plan makes one lockfile for each
// package, and names the packages in Plan.Roots, with their version when it is
// exact: the gate has judged those. Without a plan the command goes on, after a line that says so:
// this check is an addition to the gate, and its failures stop nothing. An
// advisory stops nothing either.
func Closure(g *gate.Gate, m Manager, command string, plan func(*Run) ([]string, *Stop)) int {
	// Nothing of it goes to a project.
	r := &Run{Gate: g, Manager: m, Verb: "install", Plan: Plan{Unchanged: true, LockOnly: true}, until: time.Now().Add(closureLimit)}
	r.watch()
	defer r.unwatch()
	defer func() {
		if r.Scratch != "" {
			os.RemoveAll(r.Scratch)
		}
	}()
	code := 0
	_, ended := r.guard(func() *Stop {
		code = r.closure(laneredact.Text(command), plan)
		return nil
	})
	if ended != 0 {
		return 128 + int(ended)
	}
	return code
}

func (r *Run) closure(command string, plan func(*Run) ([]string, *Stop)) int {
	h := r.Gate.Host
	unjudged := func(why string) int {
		if time.Now().After(r.until) {
			why = fmt.Sprintf("it took more than %d seconds", int(closureLimit.Seconds()))
		}
		h.Errorf("safe: %s: what it brings with it is not judged: %s", command, laneredact.Text(oneLine(strings.TrimSuffix(why, notCovered))))
		return 0
	}
	files, stop := plan(r)
	r.checkpoint()
	if stop != nil {
		return unjudged(stop.Stake)
	}
	hosts, stop := r.Hosts()
	if stop != nil {
		return unjudged(stop.Stake)
	}
	d := &decision{}
	r.decision = d
	for _, file := range files {
		graph, err := r.Manager.Graph(r, file, hosts)
		if err != nil {
			return unjudged("the lockfile of its plan cannot be read")
		}
		d.target.Ecosystem = graph.Ecosystem
		d.target.Occurrences = append(d.target.Occurrences, graph.Occurrences...)
	}
	d.difference = projectlane.Diff(d.baseline, d.target)
	d.asked = d.target.Identities()
	brought := slices.DeleteFunc(slices.Clone(d.asked), func(id identity) bool { return r.isRoot(id.Name, id.Version) || r.isRoot(id.Name, "") })
	if len(brought) == 0 && len(d.target.Occurrences) <= len(files) {
		return 0
	}
	if stop := r.keepPrivate(d); stop != nil {
		return unjudged(stop.Stake)
	}
	why, said := r.readAdvisories(d)
	r.checkpoint()
	if why != "" {
		return unjudged(said)
	}
	d.socket = r.readSocketCache(d.target)
	d.releases = r.unreadReleases(d, projectlane.ReadingSkipped, "not read")
	d.bundles = projectlane.Bundles{SchemaVersion: projectlane.BundlesSchema, Skipped: true, Members: []projectlane.BundledMember{}}
	// The gate let the named packages through, with an answer when one was due.
	for _, id := range d.asked {
		if r.isRoot(id.Name, id.Version) {
			d.answers.malice = append(d.answers.malice, id)
		}
	}
	d.report = projectlane.Decide(r.input(d)) // no standing acceptance is about malice
	h.Errorf("safe: %s: %s", command, laneredact.Text(r.broughtText(d, brought)))
	if d.report.Outcome.Class != projectlane.ClassMalice {
		return 0
	}
	left := d.report
	left.Malice = slices.DeleteFunc(slices.Clone(left.Malice), func(item projectlane.MaliceItem) bool { return item.Overridden })
	stake, _ := r.maliceText(left)
	todo, code := "do not install it, or run the command at an operator terminal to type the override for this once", host.Blocked
	if h.OperatorTerminal() {
		if r.askMalice(d) {
			return 0
		}
		if stake, todo = d.declined, d.declinedTodo; d.unread {
			code = host.Operator
		}
	}
	return h.Refuse(code, "safe: BLOCKED %s — in what it brings with it, %s; %s; details: safe explain", command, stake, todo)
}

// broughtText says what was read about the packages of a plan, on one line.
func (r *Run) broughtText(d *decision, brought []identity) string {
	bySeverity, worst := map[string]int{}, []string{}
	for _, severity := range []string{"critical", "high"} {
		for _, a := range d.report.Advisories.Introduced {
			if a.Severity == severity && slices.ContainsFunc(brought, func(id identity) bool { return id.Name == a.Name && slices.Contains(a.Versions, id.Version) }) {
				bySeverity[severity]++
				worst = append(worst, a.Name+"@"+strings.Join(a.Versions, ",")+" "+a.ID)
			}
		}
	}
	text := fmt.Sprintf("it brings %d other package(s), read for malware and blocklist entries", len(brought))
	if unread := slices.DeleteFunc(slices.Clone(d.report.Coverage), func(gap projectlane.CoverageGap) bool { return gap.Name == "" }); len(unread) > 0 {
		text += fmt.Sprintf(" (%d could not be read)", len(unread))
	}
	if len(worst) == 0 {
		return text
	}
	text += fmt.Sprintf("; advisories in them, which stop nothing here: %d critical, %d high (%s", bySeverity["critical"], bySeverity["high"], strings.Join(worst[:min(3, len(worst))], ", "))
	if more := len(worst) - 3; more > 0 {
		text += fmt.Sprintf(" and %d more", more)
	}
	return text + ")"
}
