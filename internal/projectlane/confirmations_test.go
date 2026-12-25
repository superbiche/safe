package projectlane

import (
	"reflect"
	"slices"
	"testing"
)

func confirmationsOf(malice []Identity, gap bool) Confirmations {
	if malice == nil {
		malice = []Identity{}
	}
	return Confirmations{SchemaVersion: ConfirmationsSchema, Malice: malice, EvidenceGap: gap, Answered: []Answered{}}
}

// A typed override clears the malice of the exact artifact it names, for this command, and nothing else; a confirmed evidence gap
// clears missing evidence only; and neither clears the other classes.
func TestConfirmationsClearOnlyWhatTheyName(t *testing.T) {
	ev := evidenceOf(read("a", "1.0.0"), read("b", "1.0.0")).blocklisted("a")
	target := graphOf(t, pkgs("a", "1.0.0", "b", "1.0.0"))
	if r := Decide(Input{Target: target, Evidence: ev}); r.Outcome.Class != ClassMalice {
		t.Fatalf("control: %+v", r.Outcome)
	}
	typed := confirmationsOf([]Identity{{Name: "a", Version: "1.0.0"}}, false)
	if r := Decide(Input{Target: target, Evidence: ev, Confirmations: typed}); r.Outcome.Status != "clear" || !r.Malice[0].Overridden || len(r.Records) != 0 {
		t.Fatalf("typed override: %+v %+v", r.Outcome, r.Malice)
	}
	other := confirmationsOf([]Identity{{Name: "a", Version: "2.0.0"}}, false)
	if r := Decide(Input{Target: target, Evidence: ev, Confirmations: other}); r.Outcome.Class != ClassMalice {
		t.Fatalf("an override of another version cleared malice: %+v", r.Outcome)
	}
	// the gap confirmation does not clear malice, nor an advisory
	gapOnly := confirmationsOf(nil, true)
	if r := Decide(Input{Target: target, Evidence: ev, Confirmations: gapOnly}); r.Outcome.Class != ClassMalice {
		t.Fatalf("a gap confirmation cleared malice: %+v", r.Outcome)
	}
	hi := evidenceOf(read("a", "1.0.0", hit("GHSA-h", SeverityHigh)), gap("b", "1.0.0"))
	r := Decide(Input{Target: target, Evidence: hi, Confirmations: gapOnly})
	if r.Outcome.Class != ClassAdverseAdvisory || !r.GapConfirmed {
		t.Fatalf("the gap is confirmed, the advisory is not: %+v gap=%v", r.Outcome, r.GapConfirmed)
	}
	if g := Decide(Input{Target: target, Evidence: evidenceOf(read("a", "1.0.0"), gap("b", "1.0.0")), Confirmations: gapOnly}); g.Outcome.Status != "clear" || !g.GapConfirmed || len(g.Coverage) == 0 {
		t.Fatalf("a confirmed gap stays listed and the command goes on: %+v", g)
	}
}

// The decision says what is outstanding, class by class in its own order, with the artifact whose bytes carry each advisory.
func TestOutstandingFollowsTheDecisionsOrderAndTheCoveringArtifact(t *testing.T) {
	target := bundledGraph("parent", "member")
	target["node_modules/solo"] = entry("solo", "1.0.0")
	ev := evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-c1", SeverityCritical)), read("solo", "1.0.0", hit("GHSA-h1", SeverityHigh)), gap("zzz", "1.0.0"))
	target["node_modules/zzz"] = entry("zzz", "1.0.0")
	r := Decide(Input{Target: graphOf(t, target), Evidence: ev})
	var order []string
	for _, class := range r.Outstanding {
		order = append(order, class.Class)
	}
	if !reflect.DeepEqual(order, []string{ClassBlockingAdvisory, ClassAdverseAdvisory, ClassMissingEvidence}) || r.Outstanding[0].Class != r.Outcome.Class {
		t.Fatalf("order = %v, first class left = %s", order, r.Outcome.Class)
	}
	blocking := r.Outstanding[0].Items
	if len(blocking) != 1 || blocking[0].Name != "parent" || !reflect.DeepEqual(blocking[0].Advisories, []string{"GHSA-c1"}) || !reflect.DeepEqual(blocking[0].Carried, []string{"member@2.0.0"}) {
		t.Fatalf("the blocking item is the covering artifact: %+v", blocking)
	}
	if adverse := r.Outstanding[1].Items; len(adverse) != 1 || adverse[0].Name != "solo" || adverse[0].Severity != SeverityHigh {
		t.Fatalf("%+v", adverse)
	}
}

// Within one command an answer clears its own class only: the approval it writes is a standing acceptance for the NEXT command.
func TestAnAnswerGivenDuringTheCommandClearsItsOwnClassOnly(t *testing.T) {
	young := releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 10))
	ev := evidenceOf(read("pk", "1.0.0", hit("GHSA-h", SeverityHigh)))
	approval := accept(AcceptLocalExact, "pk", "1.0.0")
	run := func(answered ...Answered) Report {
		e := ev.accepting(approval)
		e.Answered = answered
		return Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: e, Releases: young, Confirmations: Confirmations{SchemaVersion: 1, Answered: answered, Malice: []Identity{}}})
	}
	// a standing approval (no answer behind it) clears both the advisory and the wait
	if r := run(); r.Outcome.Status != "clear" {
		t.Fatalf("standing: %+v", r.Outcome)
	}
	// the approval was written by the answer to the advisory: the wait is still shown
	r := run(Answered{Name: "pk", Version: "1.0.0", Class: ClassAdverseAdvisory})
	if r.Outcome.Class != ClassWait || len(r.Outstanding) != 1 || r.Outstanding[0].Class != ClassWait {
		t.Fatalf("advisory answered: %+v %+v", r.Outcome, r.Outstanding)
	}
	// both answered: clear
	if r := run(Answered{Name: "pk", Version: "1.0.0", Class: ClassAdverseAdvisory}, Answered{Name: "pk", Version: "1.0.0", Class: ClassWait}); r.Outcome.Status != "clear" {
		t.Fatalf("both: %+v", r.Outcome)
	}
}

// The prompt lists what is unresolved in its own class: one advisory over two versions with a standing approval for one lists one.
func TestOutstandingListsOnlyTheUnresolvedOccurrencesOfItsClass(t *testing.T) {
	target := map[string]map[string]any{"node_modules/a": entry("a", "1.0.0"), "node_modules/b/node_modules/a": entry("a", "2.0.0"), "node_modules/b": entry("b", "1.0.0")}
	ev := evidenceOf(read("a", "1.0.0", hit("GHSA-c", SeverityCritical)), read("a", "2.0.0", hit("GHSA-c", SeverityCritical)), read("b", "1.0.0")).accepting(accept(AcceptLocalExact, "a", "1.0.0"))
	r := Decide(Input{Target: graphOf(t, target), Evidence: ev})
	if len(r.Outstanding) != 1 || len(r.Outstanding[0].Items) != 1 || r.Outstanding[0].Items[0].Version != "2.0.0" {
		t.Fatalf("%+v", r.Outstanding)
	}
	// a Socket block is malice, and no other result is asked about
	sock := socketOf(sroot("a", "1.0.0", SocketBlocked), sroot("b", "1.0.0", SocketPending))
	r = Decide(Input{Target: graphOf(t, pkgs("a", "1.0.0", "b", "1.0.0")), Evidence: evidenceOf(read("a", "1.0.0"), read("b", "1.0.0")), Socket: sock})
	if len(r.Outstanding) != 1 || r.Outstanding[0].Class != ClassMalice || len(r.Outstanding[0].Items) != 1 || r.Outstanding[0].Items[0].Name != "a" {
		t.Fatalf("%+v", r.Outstanding)
	}
}

// One question per artifact with every signal shown, and an artifact with malice and a blocking advisory is a mixed block.
func TestMaliceIsOneQuestionPerArtifactAndAMixedBlockIsMarked(t *testing.T) {
	ev := evidenceOf(read("a", "1.0.0", mal("MAL-1"), hit("GHSA-c", SeverityCritical))).blocklisted("a")
	r := Decide(Input{Target: graphOf(t, pkgs("a", "1.0.0")), Evidence: ev, Socket: socketOf(sroot("a", "1.0.0", SocketBlocked))})
	if len(r.Outstanding[0].Items) != 1 || len(r.Outstanding[0].Items[0].Signals) != 3 {
		t.Fatalf("malice items: %+v", r.Outstanding[0].Items)
	}
	// the malice answered, the blocking advisory that remains is a mixed block
	c := confirmationsOf([]Identity{{Name: "a", Version: "1.0.0"}}, false)
	r = Decide(Input{Target: graphOf(t, pkgs("a", "1.0.0")), Evidence: ev, Socket: socketOf(sroot("a", "1.0.0", SocketBlocked)), Confirmations: c})
	if r.Outcome.Class != ClassBlockingAdvisory || !r.Outstanding[0].Items[0].Mixed {
		t.Fatalf("%+v %+v", r.Outcome, r.Outstanding)
	}
}

// The records of a confirmed root come from the final decision, with the command-wide exclusions.
func TestConfirmedRecordsComeFromTheFinalDecision(t *testing.T) {
	approval := accept(AcceptLocalExact, "a", "1.0.0")
	base := func() Evidence {
		e := evidenceOf(read("a", "1.0.0", hit("GHSA-h", SeverityHigh)), read("b", "1.0.0")).accepting(approval)
		e.Answered = []Answered{{Name: "a", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE"}}
		return e
	}
	target := graphOf(t, pkgs("a", "1.0.0", "b", "1.0.0"))
	socket := socketOf(sroot("a", "1.0.0", SocketClear), sroot("b", "1.0.0", SocketClear))
	decide := func(e Evidence, c Confirmations) Report {
		c.Answered = e.Answered
		return Decide(Input{Target: target, Evidence: e, Socket: socket, Confirmations: c})
	}
	r := decide(base(), confirmationsOf(nil, false))
	if len(r.ConfirmedRecords) != 1 || r.ConfirmedRecords[0].Token != "WARN_TTY_OVERRIDE" || r.ConfirmedRecords[0].GateExit != 10 {
		t.Fatalf("control: %+v", r.ConfirmedRecords)
	}
	// a command confirmed on missing evidence on another root records nothing, neither kind
	gapped := base()
	gapped.Identities = []IdentityEvidence{read("a", "1.0.0", hit("GHSA-h", SeverityHigh)), gap("b", "1.0.0")}
	if r := decide(gapped, confirmationsOf(nil, true)); len(r.ConfirmedRecords) != 0 || len(r.Records) != 0 || !r.Unjudged {
		t.Fatalf("a confirmed gap: %+v %v unjudged=%v", r.ConfirmedRecords, r.Records, r.Unjudged)
	}
	// a malice override, a block override, a Socket outage: the same
	mal := base().blocklisted("b")
	if r := decide(mal, confirmationsOf([]Identity{{Name: "b", Version: "1.0.0"}}, false)); len(r.ConfirmedRecords) != 0 {
		t.Fatalf("a malice override: %+v", r.ConfirmedRecords)
	}
	blk := base()
	blk.Answered = append(blk.Answered, Answered{Name: "b", Version: "1.0.0", Class: ClassBlockingAdvisory})
	if r := decide(blk, confirmationsOf(nil, false)); len(r.ConfirmedRecords) != 0 || len(r.Records) != 0 {
		t.Fatalf("a block override: %+v", r.ConfirmedRecords)
	}
	outage := socketOf(sroot("a", "1.0.0", SocketClear), sroot("b", "1.0.0", SocketUnavailable))
	if out := Decide(Input{Target: target, Evidence: base(), Socket: outage, Confirmations: confirmationsOf(nil, false)}); slices.ContainsFunc(out.ConfirmedRecords, func(r ConfirmedRecord) bool { return r.Name == "b" }) {
		t.Fatalf("an outage: %+v", out.ConfirmedRecords)
	}
	// a root that relies on a followed authority is not recorded, and the answers stand while it is decided (a control without the
	// followed authority is recorded, so the case bites)
	followedOf := func(kind string) Report {
		e := evidenceOf(read("a", "1.0.0", hit("GHSA-h", SeverityHigh)), read("b", "1.0.0")).accepting(accept(kind, "a", "1.0.0"))
		e.Answered = []Answered{{Name: "a", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE"}}
		return Decide(Input{Target: target, Evidence: e, Socket: socket, Confirmations: confirmationsOf(nil, false)})
	}
	if r := followedOf(AcceptLocalExact); len(r.ConfirmedRecords) != 1 {
		t.Fatalf("control: %+v", r.ConfirmedRecords)
	}
	if r := followedOf(AcceptFollowedGrant); len(r.ConfirmedRecords) != 0 {
		t.Fatalf("followed: %+v", r.ConfirmedRecords)
	}
}

// One eligibility rule for both writers over the root and the bytes it carries: confirming an unrelated question (a wait)
// never exports an advisory the operator did not accept, inherited or in a bundled member.
func TestAConfirmationNeverExportsInheritedAdvisoriesOnTheRootsBytes(t *testing.T) {
	answer := []Answered{{Name: "a", Version: "2.0.0", Class: ClassWait, Token: "WARN_TTY_OVERRIDE"}}
	approval := accept(AcceptLocalExact, "a", "2.0.0")
	young := releasesOf(3, SecurityFixExempt, reading("a", "2.0.0", 10))
	run := func(base, target map[string]map[string]any, ev Evidence) Report {
		ev = ev.accepting(approval)
		ev.Answered = answer
		return Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev, Releases: young, Socket: socketOf(sroot("a", "2.0.0", SocketClear)),
			Confirmations: confirmationsOf(nil, false)})
	}
	base, target := pkgs("a", "1.0.0"), pkgs("a", "2.0.0")
	// control: nothing inherited, the confirmed root is recorded
	if r := run(base, target, evidenceOf(read("a", "2.0.0"), read("a", "1.0.0"))); r.Outcome.Status != "clear" || len(r.ConfirmedRecords) != 1 {
		t.Fatalf("control: %+v %+v", r.Outcome, r.ConfirmedRecords)
	}
	// the same high advisory in both versions: inherited, and nobody accepted it
	inherited := evidenceOf(read("a", "2.0.0", hit("GHSA-h", SeverityHigh)), read("a", "1.0.0", hit("GHSA-h", SeverityHigh)))
	if r := run(base, target, inherited); r.Outcome.Status != "clear" || len(r.ConfirmedRecords) != 0 {
		t.Fatalf("inherited: %+v %+v", r.Outcome, r.ConfirmedRecords)
	}
	// the bundled-member shape: the member's advisory is on the root's own bytes
	bundledBase := map[string]map[string]any{"node_modules/a": entry("a", "1.0.0"), "node_modules/a/node_modules/m": {"version": "1.0.0", "inBundle": true}}
	bundledTarget := map[string]map[string]any{"node_modules/a": entry("a", "2.0.0"), "node_modules/a/node_modules/m": {"version": "2.0.0", "inBundle": true}}
	member := evidenceOf(read("a", "2.0.0"), read("a", "1.0.0"), read("m", "2.0.0", hit("GHSA-h", SeverityHigh)), read("m", "1.0.0", hit("GHSA-h", SeverityHigh)))
	if r := run(bundledBase, bundledTarget, member); r.Outcome.Status != "clear" || len(r.ConfirmedRecords) != 0 {
		t.Fatalf("bundled member: %+v %+v", r.Outcome, r.ConfirmedRecords)
	}
}

// A mixed block is decided over every byte the artifact carries: malice in one bundled member, a blocking advisory in another.
func TestMixedStatusCoversEveryBundledMember(t *testing.T) {
	target := map[string]map[string]any{"node_modules/p": entry("p", "2.0.0"), "node_modules/p/node_modules/x": {"version": "2.0.0", "inBundle": true}, "node_modules/p/node_modules/y": {"version": "2.0.0", "inBundle": true}}
	ev := evidenceOf(read("p", "2.0.0"), read("x", "2.0.0", hit("GHSA-c", SeverityCritical)), read("y", "2.0.0")).blocklisted("y")
	c := confirmationsOf([]Identity{{Name: "y", Version: "2.0.0"}}, false)
	r := Decide(Input{Target: graphOf(t, target), Evidence: ev, Confirmations: c})
	if r.Outcome.Class != ClassBlockingAdvisory {
		t.Fatalf("%+v", r.Outcome)
	}
	for _, class := range r.Outstanding {
		for _, item := range class.Items {
			if item.Name == "p" && !item.Mixed {
				t.Fatalf("the parent carries malice in another member and is not mixed: %+v", item)
			}
		}
	}
}

// The followed-authority check follows the covering relation: a member's advisory cleared by a followed grant of the covering root.
func TestFollowedAuthorityOnABundledMemberIsTheRootsAuthority(t *testing.T) {
	target := map[string]map[string]any{"node_modules/a": entry("a", "2.0.0"), "node_modules/a/node_modules/m": {"version": "2.0.0", "inBundle": true}}
	decide := func(kind string) Report {
		e := evidenceOf(read("a", "2.0.0"), read("m", "2.0.0", hit("GHSA-h", SeverityHigh))).accepting(accept(kind, "a", "2.0.0"))
		e.Answered = []Answered{{Name: "a", Version: "2.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE"}}
		return Decide(Input{Target: graphOf(t, target), Evidence: e, Socket: socketOf(sroot("a", "2.0.0", SocketClear)), Confirmations: confirmationsOf(nil, false)})
	}
	if r := decide(AcceptLocalExact); r.Outcome.Status != "clear" || len(r.ConfirmedRecords) != 1 {
		t.Fatalf("control: %+v %+v", r.Outcome, r.ConfirmedRecords)
	}
	if r := decide(AcceptFollowedGrant); r.Outcome.Status != "clear" || len(r.ConfirmedRecords) != 0 {
		t.Fatalf("followed: %+v %+v", r.Outcome, r.ConfirmedRecords)
	}
}
