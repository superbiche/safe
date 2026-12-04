package projectlane

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

func tolerance(name, version string, causes ...string) Acceptance {
	return Acceptance{Kind: AcceptLocalTolerance, Name: name, Version: version, Host: DefaultRegistryHost, Advisories: []string{}, Causes: causes}
}

func installRecordsOf(report Report) []string {
	out := []string{}
	for _, item := range report.Records {
		out = append(out, item.Verdict+" "+item.Name+"@"+item.Version)
	}
	return out
}

// A standing tolerance clears what today's auto_allow_tolerate clears: a WARN cause (a young release, a Socket result short
// of a block) when EVERY cause of the item is listed; never an advisory, never a consent ask or a pending score.
func TestALocalToleranceClearsAWaitAndAWarnOnlyWhenEveryCauseIsListed(t *testing.T) {
	young := releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 10))
	ev := evidenceOf(read("pk", "1.0.0"))
	if r := decideCooldown(t, nil, pkgs("pk", "1.0.0"), young, ev); r.Outcome.Class != ClassWait {
		t.Fatalf("control: %+v", r.Outcome)
	}
	if r := decideCooldown(t, nil, pkgs("pk", "1.0.0"), young, ev.accepting(tolerance("pk", "1.0.0", "release_too_new"))); r.Outcome.Status != "clear" || r.Cooldown.Waits[0].ClearedBy[0] != AcceptLocalTolerance {
		t.Fatalf("a listed cause: %+v", r.Outcome)
	}
	if r := decideCooldown(t, nil, pkgs("pk", "1.0.0"), young, ev.accepting(tolerance("pk", "1.0.0", "socket_low_score"))); r.Outcome.Class != ClassWait {
		t.Fatalf("another cause: %+v", r.Outcome)
	}
	// Socket: the causes of the root, all of them
	low := sroot("pk", "1.0.0", SocketAdverse)
	low.Causes = []string{"socket_low_score", "socket_high_alert"}
	for name, c := range map[string]struct {
		acceptance Acceptance
		clear      bool
	}{
		"all listed":  {tolerance("pk", "1.0.0", "socket_low_score", "socket_high_alert"), true},
		"one missing": {tolerance("pk", "1.0.0", "socket_low_score"), false},
		"followed":    {accept(AcceptFollowedInstall, "pk", "1.0.0"), true},
	} {
		r := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(low), ev.accepting(c.acceptance))
		if (r.Outcome.Status == "clear") != c.clear {
			t.Errorf("%s: %+v", name, r.Outcome)
		}
	}
	consent := sroot("pk", "1.0.0", SocketConsentRequired)
	if r := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(consent), ev.accepting(tolerance("pk", "1.0.0", "socket_low_score"))); r.Outcome.Class != ClassSocketRoot {
		t.Fatalf("a consent ask is not a WARN: %+v", r.Outcome)
	}
	// never an advisory
	adv := evidenceOf(read("pk", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(tolerance("pk", "1.0.0", "osv_affecting"))
	if r := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: adv}); r.Outcome.Class != ClassAdverseAdvisory {
		t.Fatalf("a tolerance cleared an advisory: %+v", r.Outcome)
	}
}

func TestReadAcceptancesKnowsTheToleranceAndNothingElseListsCauses(t *testing.T) {
	good := `{"schema_version":1,"acceptances":[{"kind":"local_tolerance","name":"a","version":"1.0.0","host":"registry.npmjs.org","advisories":[],"causes":["release_too_new"]}]}`
	if _, err := ReadAcceptances([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{
		"no causes member":  strings.Replace(good, `,"causes":["release_too_new"]`, ``, 1),
		"tolerance no list": strings.Replace(good, `"causes":["release_too_new"]`, `"causes":[]`, 1),
		"approval causes":   strings.Replace(good, `local_tolerance`, `local_exact_approval`, 1),
		"bad cause":         strings.Replace(good, `release_too_new`, `Too New!`, 1),
	} {
		if _, err := ReadAcceptances([]byte(doc)); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

// The records of a clear decision: what the artifact's own evidence shows, nothing it only inherits.
func TestRecordsAreOnlyForIntroducedArtifactsWithTheirOwnCleanEvidence(t *testing.T) {
	ev := evidenceOf(read("kept", "1.0.0", hit("GHSA-old", SeverityHigh)), read("new", "1.0.0"), read("low", "1.0.0", hit("GHSA-low", SeverityLow)),
		read("carry", "2.0.0", hit("GHSA-old2", SeverityHigh)), read("carry", "1.0.0", hit("GHSA-old2", SeverityHigh)), gap("blind", "1.0.0"))
	base := pkgs("kept", "1.0.0", "carry", "1.0.0")
	target := pkgs("kept", "1.0.0", "new", "1.0.0", "low", "1.0.0", "carry", "2.0.0")
	roots := socketOf(sroot("new", "1.0.0", SocketClear), sroot("low", "1.0.0", SocketClear), sroot("carry", "2.0.0", SocketClear), sroot("kept", "1.0.0", SocketClear))
	report := Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev, Socket: roots})
	if report.Outcome.Status != "clear" {
		t.Fatalf("%+v", report.Outcome)
	}
	// kept is not introduced; carry@2.0.0 is introduced but carries an advisory at high that was already present: not recorded
	want := []string{"GO low@1.0.0", "GO new@1.0.0"}
	if got := installRecordsOf(report); !reflect.DeepEqual(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
	// nobody named them: the same decision with no named root records nothing, whatever the evidence
	if unnamed := Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev, Socket: socketOf()}); len(unnamed.Records) != 0 {
		t.Fatalf("unnamed artifacts were recorded: %v", installRecordsOf(unnamed))
	}
	if nosocket := Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev}); len(nosocket.Records) != 0 {
		t.Fatalf("a decision with no Socket reading recorded: %v", installRecordsOf(nosocket))
	}
	// a decision that is not clear records nothing
	stopped := Decide(Input{Target: graphOf(t, pkgs("new", "1.0.0", "bad", "1.0.0")), Evidence: evidenceOf(read("new", "1.0.0"), read("bad", "1.0.0", hit("GHSA-x", SeverityHigh)))})
	if stopped.Outcome.Status == "clear" || len(stopped.Records) != 0 {
		t.Fatalf("%+v / %v", stopped.Outcome, stopped.Records)
	}
}

func TestRecordsFollowWhoClearedTheArtifact(t *testing.T) {
	young := releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 10), reading("fol", "1.0.0", 10))
	ev := evidenceOf(read("pk", "1.0.0"), read("fol", "1.0.0"))
	// tolerated: a WARN_TOLERATED record carrying the cause
	r := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: ev.accepting(tolerance("pk", "1.0.0", "release_too_new")), Releases: young, Socket: socketOf(sroot("pk", "1.0.0", SocketClear))})
	if got := installRecordsOf(r); !reflect.DeepEqual(got, []string{"WARN_TOLERATED pk@1.0.0"}) {
		t.Fatalf("tolerated: %v %v", got, r.Records)
	}
	// cleared by a followed authority: another origin's decision, never recorded (and so never exported again)
	r = Decide(Input{Target: graphOf(t, pkgs("fol", "1.0.0")), Evidence: ev.accepting(accept(AcceptFollowedInstall, "fol", "1.0.0")), Releases: young, Socket: socketOf(sroot("fol", "1.0.0", SocketClear))})
	if r.Outcome.Status != "clear" || len(r.Records) != 0 {
		t.Fatalf("followed: %+v %v", r.Outcome, r.Records)
	}
	// a local approval: stored already, not a new record
	r = Decide(Input{Target: graphOf(t, pkgs("fol", "1.0.0")), Evidence: ev.accepting(accept(AcceptLocalExact, "fol", "1.0.0")), Releases: young, Socket: socketOf(sroot("fol", "1.0.0", SocketClear))})
	if len(r.Records) != 0 {
		t.Fatalf("local approval recorded: %v", r.Records)
	}
	// a named root whose Socket result is clear is recorded GO with the socket reason; one cleared by a followed allowance is not
	root := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: ev, Socket: socketOf(sroot("pk", "1.0.0", SocketClear))})
	if got := installRecordsOf(root); !reflect.DeepEqual(got, []string{"GO pk@1.0.0"}) {
		t.Fatalf("root: %v %v", got, root.Records)
	}
	root = Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: ev.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0")), Socket: socketOf(sroot("pk", "1.0.0", SocketConsentRequired))})
	if root.Outcome.Status != "clear" || len(root.Records) != 0 {
		t.Fatalf("followed root: %+v %v", root.Outcome, root.Records)
	}
	// bundled members are not records of their own
	bundled := map[string]map[string]any{"node_modules/b": entry("b", "2.0.0"), "node_modules/b/node_modules/bund": {"version": "1.0.0", "inBundle": true}}
	r = Decide(Input{Target: graphOf(t, bundled), Evidence: evidenceOf(read("b", "2.0.0"), read("bund", "1.0.0")), Socket: socketOf(sroot("b", "2.0.0", SocketClear))})
	if got := installRecordsOf(r); !reflect.DeepEqual(got, []string{"GO b@2.0.0"}) {
		t.Fatalf("bundled: %v", got)
	}
}

func TestACoveringClearanceByTheFollowedOverrideAndTheApprovalMatchTheTable(t *testing.T) {
	blocking := evidenceOf(read("pk", "1.0.0", hit("GHSA-c1", SeverityCritical), hit("GHSA-c2", SeverityCritical)))
	for name, c := range map[string]struct {
		acceptance Acceptance
		clear      bool
	}{
		"local approval":             {accept(AcceptLocalExact, "pk", "1.0.0"), true},
		"followed install allowance": {accept(AcceptFollowedInstall, "pk", "1.0.0"), false},
		"followed grant":             {accept(AcceptFollowedGrant, "pk", "1.0.0"), false},
		"override covering all":      {accept(AcceptFollowedOverride, "pk", "1.0.0", "GHSA-c1", "GHSA-c2"), true},
		"override covering only one": {accept(AcceptFollowedOverride, "pk", "1.0.0", "GHSA-c1"), false},
		"tolerance":                  {tolerance("pk", "1.0.0", "osv_affecting"), false},
	} {
		r := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: blocking.accepting(c.acceptance)})
		if (r.Outcome.Status == "clear") != c.clear {
			t.Errorf("%s: %+v", name, r.Outcome)
		}
	}
	// nothing clears malice, a missing reading or an unbound graph
	for name, ev := range map[string]Evidence{
		"malware":   evidenceOf(read("pk", "1.0.0", mal("MAL-1"))),
		"blocklist": evidenceOf(read("pk", "1.0.0")).blocklisted("pk"),
		"gap":       evidenceOf(gap("pk", "1.0.0")),
	} {
		all := ev.accepting(accept(AcceptLocalExact, "pk", "1.0.0"), accept(AcceptFollowedGrant, "pk", "1.0.0"), accept(AcceptFollowedInstall, "pk", "1.0.0"), tolerance("pk", "1.0.0", "release_too_new"))
		if r := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: all}); r.Outcome.Status == "clear" {
			t.Errorf("%s was cleared", name)
		}
	}
}

// Bundled bytes: an acceptance is for the artifact whose bytes carry the advisory, and must cover all of them.
func TestBundledBytesAreJudgedUnderTheirCoveringArtifact(t *testing.T) {
	target := map[string]map[string]any{"node_modules/clean": entry("clean", "2.0.0"), "node_modules/clean/node_modules/bund": {"version": "1.0.0", "inBundle": true}}
	ev := evidenceOf(read("clean", "2.0.0"), read("bund", "1.0.0", hit("GHSA-b1", SeverityCritical), hit("GHSA-b2", SeverityCritical)))
	for name, c := range map[string]struct {
		acceptance Acceptance
		clear      bool
	}{
		"local approval of the covering artifact":       {accept(AcceptLocalExact, "clean", "2.0.0"), true},
		"override of the covering artifact, all":        {accept(AcceptFollowedOverride, "clean", "2.0.0", "GHSA-b1", "GHSA-b2"), true},
		"override of the covering artifact, one of two": {accept(AcceptFollowedOverride, "clean", "2.0.0", "GHSA-b1"), false},
		"approval of a standalone namesake":             {accept(AcceptLocalExact, "bund", "1.0.0"), false},
	} {
		r := Decide(Input{Target: graphOf(t, target), Evidence: ev.accepting(c.acceptance)})
		if (r.Outcome.Status == "clear") != c.clear {
			t.Errorf("%s: %+v", name, r.Outcome)
		}
	}
	r := Decide(Input{Target: graphOf(t, target), Evidence: ev})
	if len(r.Wanted) != 1 || r.Wanted[0].Name != "clean" || r.Wanted[0].Version != "2.0.0" || !reflect.DeepEqual(r.Wanted[0].BlockingAdvisories, []string{"GHSA-b1", "GHSA-b2"}) {
		t.Fatalf("the acceptance reader is asked about the covering artifact with every advisory under its bytes: %+v", r.Wanted)
	}
	// a root whose bytes carry a high advisory is not eligible for a record, introduced or already present
	member := evidenceOf(read("clean", "2.0.0"), read("bund", "1.0.0", hit("GHSA-h", SeverityHigh)))
	base := map[string]map[string]any{"node_modules/clean": entry("clean", "1.0.0"), "node_modules/clean/node_modules/bund": {"version": "1.0.0", "inBundle": true}}
	member.Identities = append(member.Identities, read("clean", "1.0.0"))
	r = Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: member, Socket: socketOf(sroot("clean", "2.0.0", SocketClear))})
	if r.Outcome.Status != "clear" || len(r.Records) != 0 {
		t.Fatalf("an inherited advisory in the bytes: %+v %v", r.Outcome, r.Records)
	}
}

// Today's tolerance applies only to an artifact with no affecting advisory.
func TestAToleranceNeedsAnArtifactWithNoAdvisoryAtAll(t *testing.T) {
	low := sroot("pk", "1.0.0", SocketAdverse)
	low.Causes = []string{"socket_low_score"}
	moderate := evidenceOf(read("pk", "1.0.0", hit("GHSA-m", SeverityModerate))).accepting(tolerance("pk", "1.0.0", "socket_low_score"))
	if r := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(low), moderate); r.Outcome.Status == "clear" {
		t.Fatalf("a tolerance cleared a Socket warning on an artifact with an affecting advisory: %+v", r.Outcome)
	}
	clean := evidenceOf(read("pk", "1.0.0")).accepting(tolerance("pk", "1.0.0", "socket_low_score"))
	if r := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(low), clean); r.Outcome.Status != "clear" {
		t.Fatalf("control: %+v", r.Outcome)
	}
}

func TestTheDecisionNamesTheIdentitiesItFoundAdverseEvidenceOn(t *testing.T) {
	ev := evidenceOf(read("a", "1.0.0", hit("GHSA-c", SeverityCritical)), read("b", "1.0.0", hit("GHSA-h", SeverityHigh)), read("c", "1.0.0"), read("m", "1.0.0")).blocklisted("m")
	r := Decide(Input{Target: graphOf(t, pkgs("a", "1.0.0", "b", "1.0.0", "c", "1.0.0", "m", "1.0.0")), Evidence: ev, Socket: socketOf(sroot("c", "1.0.0", SocketAdverse))})
	got := []string{}
	for _, identity := range r.Adverse {
		got = append(got, identity.Name+"@"+identity.Version)
	}
	if !reflect.DeepEqual(got, []string{"a@1.0.0", "b@1.0.0", "c@1.0.0", "m@1.0.0"}) {
		t.Fatalf("adverse = %v", got)
	}
}

func bundledGraph(parent, member string) map[string]map[string]any {
	return map[string]map[string]any{
		"node_modules/" + parent:                             entry(parent, "2.0.0"),
		"node_modules/" + parent + "/node_modules/" + member: {"version": "2.0.0", "inBundle": true},
	}
}

// An override of the covering artifact covers EVERY blocking advisory under its bytes, inherited or new, once one is new.
func TestAnOverrideOfTheCoveringArtifactCoversInheritedAndNewAdvisoriesUnderItsBytes(t *testing.T) {
	base := bundledGraph("parent", "member")
	base["node_modules/parent"] = entry("parent", "1.0.0")
	base["node_modules/parent/node_modules/member"] = map[string]any{"version": "1.0.0", "inBundle": true}
	target := bundledGraph("parent", "member")
	ev := evidenceOf(read("parent", "1.0.0"), read("parent", "2.0.0"), read("member", "1.0.0", hit("GHSA-old", SeverityCritical)),
		read("member", "2.0.0", hit("GHSA-old", SeverityCritical), hit("GHSA-new", SeverityCritical)))
	decide := func(acceptance Acceptance) Report {
		return Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev.accepting(acceptance)})
	}
	if r := decide(accept(AcceptFollowedOverride, "parent", "2.0.0", "GHSA-new")); r.Outcome.Status == "clear" {
		t.Fatalf("an override listing only the new advisory cleared the bytes: %+v", r.Outcome)
	}
	if r := decide(accept(AcceptFollowedOverride, "parent", "2.0.0", "GHSA-new", "GHSA-old")); r.Outcome.Status != "clear" {
		t.Fatalf("an override listing both did not: %+v", r.Outcome)
	}
	r := Decide(Input{Baseline: graphOf(t, base), HasBaseline: true, Target: graphOf(t, target), Evidence: ev})
	if len(r.Wanted) != 1 || r.Wanted[0].Name != "parent" || !reflect.DeepEqual(r.Wanted[0].BlockingAdvisories, []string{"GHSA-new", "GHSA-old"}) {
		t.Fatalf("the reader is asked for the whole set: %+v", r.Wanted)
	}
}

// A moderate advisory on a member bundled in the root vetoes the tolerance, as one on the root does.
func TestAToleranceIsVetoedByAnAdvisoryOnABundledMember(t *testing.T) {
	target := bundledGraph("parent", "member")
	low := sroot("parent", "2.0.0", SocketAdverse)
	low.Causes = []string{"socket_low_score"}
	for name, c := range map[string]struct {
		evidence Evidence
		clear    bool
	}{
		"member with a moderate advisory": {evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-m", SeverityModerate))), false},
		"member with none":                {evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0")), true},
	} {
		r := Decide(Input{Target: graphOf(t, target), Evidence: c.evidence.accepting(tolerance("parent", "2.0.0", "socket_low_score")), Socket: socketOf(low)})
		if (r.Outcome.Status == "clear") != c.clear {
			t.Errorf("%s: %+v", name, r.Outcome)
		}
	}
}

// The artifacts whose receipts are superseded: the identity the evidence is on and the artifact whose bytes carry it,
// bound to exact version and host, and no limit on their number.
func TestTheReceiptsSupersededAreTheIdentityAndTheArtifactWhoseBytesCarryIt(t *testing.T) {
	target := bundledGraph("parent", "member")
	r := Decide(Input{Target: graphOf(t, target), Evidence: evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-c", SeverityCritical)))})
	got := []string{}
	for _, item := range r.Adverse {
		got = append(got, item.Name+"@"+item.Version+" "+item.Host)
	}
	if !reflect.DeepEqual(got, []string{"member@2.0.0 " + DefaultRegistryHost, "parent@2.0.0 " + DefaultRegistryHost}) {
		t.Fatalf("adverse = %v", got)
	}
}

// With a cooldown set, a root is eligible only on an exact publish-time reading; with the cooldown off it is as eligible as
// today's gate makes it.
func TestARootNeedsItsPublishTimeOnlyWhenACooldownIsSet(t *testing.T) {
	ev := evidenceOf(read("pk", "1.0.0"))
	for name, c := range map[string]struct {
		releases *Releases
		want     int
	}{
		"cooldown set, exact time":      {releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 2400)), 1},
		"cooldown set, bounded":         {releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 2400).bounded(2400)), 0},
		"cooldown set, no reading":      {releasesOf(3, SecurityFixExempt), 0},
		"cooldown off, no reading":      {releasesOf(0, SecurityFixExempt), 1},
		"no release reading in a given": {nil, 1},
	} {
		r := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: ev, Releases: c.releases, Socket: socketOf(sroot("pk", "1.0.0", SocketClear))})
		if len(r.Records) != c.want {
			t.Errorf("%s: records = %v", name, installRecordsOf(r))
		}
	}
}

// OwnCleared on AdverseItem (ticket 2116): true only when the operator's own authority (local_exact_approval or
// local_tolerance) clears EVERY adverse signal on the exact artifact and on the bytes it covers. Malice, a blocking advisory,
// a signal nothing clears and one only a followed authority clears are false.
func TestAdverseIdentitiesOwnClearedByClassAndClearance(t *testing.T) {
	find := func(t *testing.T, r Report, name, version string) AdverseItem {
		t.Helper()
		for _, item := range r.Adverse {
			if item.Name == name && item.Version == version {
				return item
			}
		}
		t.Fatalf("%s@%s missing from report.Adverse: %+v", name, version, r.Adverse)
		return AdverseItem{}
	}
	low := sroot("pk", "1.0.0", SocketAdverse)
	low.Causes = []string{"socket_low_score"}
	young := releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 10))
	cleanEv := evidenceOf(read("pk", "1.0.0"))
	advEv := evidenceOf(read("pk", "1.0.0", hit("GHSA-h1", SeverityHigh)))
	blkEv := evidenceOf(read("pk", "1.0.0", hit("GHSA-c1", SeverityCritical)))
	malEv := evidenceOf(read("pk", "1.0.0", mal("MAL-1")))
	blEv := evidenceOf(read("pk", "1.0.0")).blocklisted("pk")
	pkGraph := graphOf(t, pkgs("pk", "1.0.0"))
	overridePk := confirmationsOf([]Identity{{Name: "pk", Version: "1.0.0"}}, false, nil)

	cases := []struct {
		name string
		in   Input
		want bool
	}{
		// Malice: always false, overridden or not
		{"malice blocklist none", Input{Target: pkGraph, Evidence: blEv}, false},
		{"malice blocklist overridden", Input{Target: pkGraph, Evidence: blEv, Confirmations: overridePk}, false},
		{"malice malware overridden", Input{Target: pkGraph, Evidence: malEv, Confirmations: overridePk}, false},
		{"malice socket blocked none", Input{Target: pkGraph, Evidence: cleanEv, Socket: socketOf(sroot("pk", "1.0.0", SocketBlocked))}, false},
		{"malice socket blocked overridden", Input{Target: pkGraph, Evidence: cleanEv, Socket: socketOf(sroot("pk", "1.0.0", SocketBlocked)), Confirmations: overridePk}, false},
		// ... and with the operator's approval of the artifact in place: an approval never makes malice the operator's own
		{"malice blocklist with a local approval", Input{Target: pkGraph, Evidence: blEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), Confirmations: overridePk}, false},
		{"malice malware with a local approval", Input{Target: pkGraph, Evidence: malEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), Confirmations: overridePk}, false},
		{"malice socket blocked with a local approval", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), Socket: socketOf(sroot("pk", "1.0.0", SocketBlocked)), Confirmations: overridePk}, false},
		// Blocking advisory: always false, cleared or not
		{"blocking none", Input{Target: pkGraph, Evidence: blkEv}, false},
		{"blocking local approval", Input{Target: pkGraph, Evidence: blkEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0"))}, false},
		{"blocking followed override", Input{Target: pkGraph, Evidence: blkEv.accepting(accept(AcceptFollowedOverride, "pk", "1.0.0", "GHSA-c1"))}, false},
		// Adverse advisory: true only on local approval
		{"adverse advisory none", Input{Target: pkGraph, Evidence: advEv}, false},
		{"adverse advisory local approval", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0"))}, true},
		{"adverse advisory followed grant", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptFollowedGrant, "pk", "1.0.0"))}, false},
		{"adverse advisory followed install", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0"))}, false},
		{"adverse advisory followed closure", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptFollowedClosure, "pk", "1.0.0", "GHSA-h1"))}, false},
		// Socket adverse: true on local approval or local tolerance, false on none or followed
		{"socket adverse none", Input{Target: pkGraph, Evidence: cleanEv, Socket: socketOf(low)}, false},
		{"socket adverse local approval", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), Socket: socketOf(low)}, true},
		{"socket adverse tolerance", Input{Target: pkGraph, Evidence: cleanEv.accepting(tolerance("pk", "1.0.0", "socket_low_score")), Socket: socketOf(low)}, true},
		{"socket adverse followed grant", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedGrant, "pk", "1.0.0")), Socket: socketOf(low)}, false},
		{"socket adverse followed install", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0")), Socket: socketOf(low)}, false},
		// Cooldown wait: true on local approval or local tolerance, false on none or followed
		{"wait none", Input{Target: pkGraph, Evidence: cleanEv, Releases: young}, false},
		{"wait local approval", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), Releases: young}, true},
		{"wait tolerance", Input{Target: pkGraph, Evidence: cleanEv.accepting(tolerance("pk", "1.0.0", "release_too_new")), Releases: young}, true},
		{"wait followed grant", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedGrant, "pk", "1.0.0")), Releases: young}, false},
		{"wait followed install", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0")), Releases: young}, false},
		{"wait followed closure", Input{Target: pkGraph, Evidence: cleanEv.accepting(Acceptance{Kind: AcceptFollowedClosure, Name: "pk", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{}, Causes: []string{"release_too_new"}}), Releases: young}, false},
	}
	for _, tc := range cases {
		r := Decide(tc.in)
		got := find(t, r, "pk", "1.0.0")
		if got.OwnCleared != tc.want {
			t.Errorf("%s: OwnCleared = %v, want %v (outcome=%+v)", tc.name, got.OwnCleared, tc.want, r.Outcome)
		}
	}

	// A receipt is of ONE artifact, and so is the flag. An advisory item names every version of the package that carries the
	// advisory and is cleared for all of them or for none: the flag is not read off it.
	twoVersions := map[string]map[string]any{
		"node_modules/pk":                   entry("pk", "1.0.0"),
		"node_modules/host/node_modules/pk": entry("pk", "2.0.0"),
		"node_modules/host":                 entry("host", "1.0.0"),
	}
	sameAdvisory := evidenceOf(read("pk", "1.0.0", hit("GHSA-h1", SeverityHigh)), read("pk", "2.0.0", hit("GHSA-h1", SeverityHigh)), read("host", "1.0.0"))
	siblings := []struct {
		name         string
		ev           Evidence
		first, other bool
		cleared      bool
	}{
		// the approved version keeps its flag beside a sibling version nothing clears (the item is not cleared, the command stops)
		{"approved beside an unaccepted sibling", sameAdvisory.accepting(accept(AcceptLocalExact, "pk", "1.0.0")), true, false, false},
		// ... and beside a sibling version only a followed authority clears (the item is cleared, by both kinds)
		{"approved beside a followed sibling", sameAdvisory.accepting(accept(AcceptLocalExact, "pk", "1.0.0"), accept(AcceptFollowedInstall, "pk", "2.0.0")), true, false, true},
		{"both approved", sameAdvisory.accepting(accept(AcceptLocalExact, "pk", "1.0.0"), accept(AcceptLocalExact, "pk", "2.0.0")), true, true, true},
		{"both followed", sameAdvisory.accepting(accept(AcceptFollowedGrant, "pk", "1.0.0"), accept(AcceptFollowedInstall, "pk", "2.0.0")), false, false, true},
	}
	for _, tc := range siblings {
		r := Decide(Input{Target: graphOf(t, twoVersions), Evidence: tc.ev})
		if len(r.Advisories.Introduced) != 1 || r.Advisories.Introduced[0].Cleared != tc.cleared {
			t.Fatalf("%s: one advisory item for both versions, cleared=%v, is the premise: %+v", tc.name, tc.cleared, r.Advisories.Introduced)
		}
		if got := find(t, r, "pk", "1.0.0"); got.OwnCleared != tc.first {
			t.Errorf("%s: pk@1.0.0 OwnCleared = %v, want %v", tc.name, got.OwnCleared, tc.first)
		}
		if got := find(t, r, "pk", "2.0.0"); got.OwnCleared != tc.other {
			t.Errorf("%s: pk@2.0.0 OwnCleared = %v, want %v", tc.name, got.OwnCleared, tc.other)
		}
	}

	// Two advisories on one artifact, the second also on a sibling version nothing clears: the approval clears both on the
	// artifact it is of, and the sibling stays uncleared.
	twoAdvEv := evidenceOf(
		read("pk", "1.0.0", hit("GHSA-h1", SeverityHigh), hit("GHSA-h2", SeverityHigh)),
		read("pk", "2.0.0", hit("GHSA-h2", SeverityHigh)),
		read("host", "1.0.0"),
	).accepting(accept(AcceptLocalExact, "pk", "1.0.0"))
	r := Decide(Input{Target: graphOf(t, twoVersions), Evidence: twoAdvEv})
	if got := find(t, r, "pk", "1.0.0"); !got.OwnCleared {
		t.Errorf("two advisories under one approval: pk@1.0.0 OwnCleared = false, want true")
	}
	if got := find(t, r, "pk", "2.0.0"); got.OwnCleared {
		t.Errorf("two advisories, the sibling not accepted: pk@2.0.0 OwnCleared = true, want false")
	}

	// Two signals on one artifact, one of them cleared by nothing of the operator's: an adverse advisory under the approval's
	// answer for its own class only, and a wait no answer was given for in this command.
	twoSignals := evidenceOf(read("pk", "1.0.0", hit("GHSA-h1", SeverityHigh))).accepting(accept(AcceptLocalExact, "pk", "1.0.0"))
	twoSignals.Answered = []Answered{{Name: "pk", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE"}}
	r = Decide(Input{Target: pkGraph, Evidence: twoSignals, Releases: young,
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: twoSignals.Answered}})
	if got := find(t, r, "pk", "1.0.0"); got.OwnCleared {
		t.Errorf("an advisory answered and a wait not yet answered: pk@1.0.0 OwnCleared = true, want false")
	}

	// The operator's own authority and a followed one on the SAME artifact: the approval or the tolerance alone clears it, so
	// it is the operator's own, in whatever order the acceptances are listed.
	both := []struct {
		name string
		in   Input
	}{
		{"advisory: followed listed first", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0"), accept(AcceptLocalExact, "pk", "1.0.0"))}},
		{"advisory: approval listed first", Input{Target: pkGraph, Evidence: advEv.accepting(accept(AcceptLocalExact, "pk", "1.0.0"), accept(AcceptFollowedGrant, "pk", "1.0.0"))}},
		{"socket: followed and tolerance", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0"), tolerance("pk", "1.0.0", "socket_low_score")), Socket: socketOf(low)}},
		{"wait: followed and tolerance", Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedGrant, "pk", "1.0.0"), tolerance("pk", "1.0.0", "release_too_new")), Releases: young}},
	}
	for _, tc := range both {
		if got := find(t, Decide(tc.in), "pk", "1.0.0"); !got.OwnCleared {
			t.Errorf("%s: OwnCleared = false, want true", tc.name)
		}
	}
	// a tolerance that does not list the cause clears nothing of the operator's, whatever a followed authority clears
	if got := find(t, Decide(Input{Target: pkGraph, Evidence: cleanEv.accepting(accept(AcceptFollowedInstall, "pk", "1.0.0"), tolerance("pk", "1.0.0", "release_too_new")), Socket: socketOf(low)}), "pk", "1.0.0"); got.OwnCleared {
		t.Errorf("socket: followed, and a tolerance of another cause: OwnCleared = true, want false")
	}

	// Bundled member cleared by covering artifact's approval, while covering artifact itself has an uncleared Socket adverse
	// (e.g. during a prompt loop where the advisory was answered for its own class only and Socket is still outstanding): false
	bundled := bundledGraph("parent", "member")
	parentLow := sroot("parent", "2.0.0", SocketAdverse)
	parentLow.Causes = []string{"socket_low_score"}
	bundEv := evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-b1", SeverityHigh))).
		accepting(accept(AcceptLocalExact, "parent", "2.0.0"))
	bundEv.Answered = []Answered{{Name: "parent", Version: "2.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE"}}
	r = Decide(Input{Target: graphOf(t, bundled), Evidence: bundEv, Socket: socketOf(parentLow),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: bundEv.Answered}})
	if got := find(t, r, "parent", "2.0.0"); got.OwnCleared {
		t.Errorf("member cleared, covering artifact uncleared: parent OwnCleared = true, want false")
	}

	// A member only a followed authority of its covering artifact clears, nothing adverse on the covering artifact itself:
	// the artifact carries those bytes, so it is not the operator's own
	bundFollowed := evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-b1", SeverityHigh))).
		accepting(accept(AcceptFollowedInstall, "parent", "2.0.0"))
	r = Decide(Input{Target: graphOf(t, bundled), Evidence: bundFollowed, Socket: socketOf(sroot("parent", "2.0.0", SocketClear))})
	if got := find(t, r, "parent", "2.0.0"); got.OwnCleared {
		t.Errorf("member cleared by a followed authority alone: parent OwnCleared = true, want false")
	}

	// Bundled member cleared by covering artifact's standing approval, nothing uncleared on covering artifact: true
	bundStanding := evidenceOf(read("parent", "2.0.0"), read("member", "2.0.0", hit("GHSA-b1", SeverityHigh))).
		accepting(accept(AcceptLocalExact, "parent", "2.0.0"))
	r = Decide(Input{Target: graphOf(t, bundled), Evidence: bundStanding, Socket: socketOf(sroot("parent", "2.0.0", SocketClear))})
	if got := find(t, r, "parent", "2.0.0"); !got.OwnCleared {
		t.Errorf("member own-cleared and covering artifact clear: parent OwnCleared = false, want true")
	}

	// Ticket 1711: followed_closure_allowance is a followed authority and NEVER counts as OwnCleared.
	closureAcc := Acceptance{Kind: AcceptFollowedClosure, Name: "pk", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-h1"}, Causes: []string{"release_too_new"}}
	r = Decide(Input{Target: pkGraph, Evidence: advEv.accepting(closureAcc)})
	if got := find(t, r, "pk", "1.0.0"); got.OwnCleared {
		t.Errorf("adverse advisory cleared only by followed_closure_allowance: OwnCleared = true, want false")
	}
	r = Decide(Input{Target: pkGraph, Evidence: cleanEv.accepting(closureAcc), Releases: young})
	if got := find(t, r, "pk", "1.0.0"); got.OwnCleared {
		t.Errorf("wait cleared only by followed_closure_allowance: OwnCleared = true, want false")
	}
}

func TestConfirmedClosureRecordsEligibleAndScoping(t *testing.T) {
	target := map[string]map[string]any{
		"node_modules/root":                       entry("root", "1.0.0"),
		"node_modules/hdep":                       entry("hdep", "1.0.0"),
		"node_modules/root/node_modules/ndep":     entry("ndep", "2.0.0"),
		"node_modules/cover":                      entry("cover", "1.0.0"),
		"node_modules/cover/node_modules/bundled": {"version": "0.1.0", "inBundle": true},
		"node_modules/unconfirmed":                entry("unconfirmed", "1.0.0"),
		"node_modules/mirror":                     with(entry("mirror", "1.0.0"), map[string]any{"resolved": "https://mirror.example/mirror/-/mirror-1.0.0.tgz"}),
	}
	ev := evidenceOf(
		read("root", "1.0.0", hit("GHSA-root", SeverityHigh)),
		read("hdep", "1.0.0", hit("GHSA-h1", SeverityHigh)),
		read("ndep", "2.0.0", hit("GHSA-n1", SeverityHigh)),
		read("cover", "1.0.0"),
		read("bundled", "0.1.0", hit("GHSA-b1", SeverityHigh)),
		read("unconfirmed", "1.0.0"),
		read("mirror", "1.0.0", hit("GHSA-m1", SeverityHigh)),
	).accepting(
		accept(AcceptLocalExact, "root", "1.0.0"),
		accept(AcceptLocalExact, "hdep", "1.0.0"),
		accept(AcceptLocalExact, "ndep", "2.0.0"),
		accept(AcceptLocalExact, "cover", "1.0.0"),
		Acceptance{Kind: AcceptLocalExact, Name: "mirror", Version: "1.0.0", Host: "mirror.example", Advisories: []string{}, Causes: []string{}},
	)
	answered := []Answered{
		{Name: "root", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-root"}},
		{Name: "hdep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-h1"}},
		{Name: "ndep", Version: "2.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-n1"}},
		{Name: "ndep", Version: "2.0.0", Class: ClassWait, Token: "WARN_TTY_OVERRIDE"},
		{Name: "cover", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-b1"}},
		{Name: "mirror", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-m1"}},
	}
	ev.Answered = answered
	rel := releasesOf(3, SecurityFixExempt,
		reading("root", "1.0.0", 2400).root(),
		reading("hdep", "1.0.0", 2400),
		reading("ndep", "2.0.0", 10),
		reading("cover", "1.0.0", 2400),
		reading("unconfirmed", "1.0.0", 2400),
		reading("mirror", "1.0.0", 2400),
	)
	r := Decide(Input{
		Target:        graphWithHosts(t, target, Hosts{Registry: []string{"mirror.example"}, PublicEvidence: []string{"mirror.example"}}),
		Evidence:      ev,
		RegistryHosts: []string{"mirror.example"},
		Releases:      rel,
		Socket:        socketOf(sroot("root", "1.0.0", SocketClear)),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: answered},
	})
	if r.Outcome.Status != "clear" {
		t.Fatalf("outcome = %+v", r.Outcome)
	}
	if len(r.ConfirmedRecords) != 1 || r.ConfirmedRecords[0].Name != "root" {
		t.Fatalf("ConfirmedRecords = %+v, want only root", r.ConfirmedRecords)
	}
	want := []ConfirmedClosureRecord{
		{Name: "cover", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-b1"}, Wait: false},
		{Name: "hdep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-h1"}, Wait: false},
		{Name: "ndep", Version: "2.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-n1"}, Wait: true},
	}
	if !reflect.DeepEqual(r.ConfirmedClosureRecords, want) {
		t.Fatalf("ConfirmedClosureRecords = %+v, want %+v", r.ConfirmedClosureRecords, want)
	}
	if len(r.SkippedClosureRecords) != 0 {
		t.Fatalf("SkippedClosureRecords = %+v, want empty", r.SkippedClosureRecords)
	}
}

func TestConfirmedClosureRecordsPromptBinding(t *testing.T) {
	target := graphOf(t, pkgs("dep", "1.0.0"))
	ev := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh), hit("GHSA-2", SeverityHigh))).
		accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
	// Only GHSA-1 was shown at the prompt -> GHSA-2 was NOT accepted -> rootBytesEligible rejects dep.
	partial := ev
	partial.Answered = []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1"}}}
	r := Decide(Input{Target: target, Evidence: partial, Socket: socketOf(), Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: partial.Answered}})
	if r.Outcome.Status != "clear" || len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("partial shown list must not record: outcome=%+v records=%+v", r.Outcome, r.ConfirmedClosureRecords)
	}
	// Both shown + bogus GHSA-999 not in evidence + bogus wait answer when no wait exists -> records only GHSA-1, GHSA-2 with wait=false.
	full := ev
	full.Answered = []Answered{
		{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1", "GHSA-2", "GHSA-999"}},
		{Name: "dep", Version: "1.0.0", Class: ClassWait, Token: "WARN_TTY_OVERRIDE"},
	}
	r = Decide(Input{Target: target, Evidence: full, Socket: socketOf(), Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: full.Answered}})
	want := []ConfirmedClosureRecord{{Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1", "GHSA-2"}, Wait: false}}
	if !reflect.DeepEqual(r.ConfirmedClosureRecords, want) {
		t.Fatalf("ConfirmedClosureRecords = %+v, want %+v", r.ConfirmedClosureRecords, want)
	}
}

func TestConfirmedClosureRecordsExclusionsAndNoLaundering(t *testing.T) {
	baseTarget := graphOf(t, pkgs("dep", "1.0.0", "other", "1.0.0"))
	ans := []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1"}}}
	mkEv := func(acc ...Acceptance) Evidence {
		e := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh)), read("other", "1.0.0")).accepting(acc...)
		e.Answered = ans
		return e
	}
	// Control: eligible -> recorded
	ctrl := Decide(Input{Target: baseTarget, Evidence: mkEv(accept(AcceptLocalExact, "dep", "1.0.0")), Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}})
	if len(ctrl.ConfirmedClosureRecords) != 1 {
		t.Fatalf("control failed: %+v", ctrl.ConfirmedClosureRecords)
	}
	// Missing evidence confirmed -> excluded
	gapEv := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh)), gap("other", "1.0.0")).accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
	gapEv.Answered = ans
	if r := Decide(Input{Target: baseTarget, Evidence: gapEv, Socket: socketOf(), Confirmations: Confirmations{SchemaVersion: 1, EvidenceGap: true, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("missing evidence confirmed must not record: %+v", r.ConfirmedClosureRecords)
	}
	// Malice override -> excluded
	malEv := mkEv(accept(AcceptLocalExact, "dep", "1.0.0")).blocklisted("other")
	if r := Decide(Input{Target: baseTarget, Evidence: malEv, Socket: socketOf(), Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{{Name: "other", Version: "1.0.0"}}, Socket: []Identity{}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("malice override must not record: %+v", r.ConfirmedClosureRecords)
	}
	// Blocking advisory override -> excluded
	blkAns := append(append([]Answered{}, ans...), Answered{Name: "other", Version: "1.0.0", Class: ClassBlockingAdvisory})
	blkEv := mkEv(accept(AcceptLocalExact, "dep", "1.0.0"))
	blkEv.Answered = blkAns
	if r := Decide(Input{Target: baseTarget, Evidence: blkEv, Socket: socketOf(), Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: blkAns}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("blocking advisory override must not record: %+v", r.ConfirmedClosureRecords)
	}
	// Socket outage confirmed -> excluded
	if r := Decide(Input{Target: baseTarget, Evidence: mkEv(accept(AcceptLocalExact, "dep", "1.0.0")), Socket: socketOf(sroot("other", "1.0.0", SocketUnavailable)),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{{Name: "other", Version: "1.0.0"}}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("socket outage confirmed must not record: %+v", r.ConfirmedClosureRecords)
	}
	// Already-present high advisory -> excluded
	inherited := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh), hit("GHSA-old", SeverityHigh)), read("dep", "0.9.0", hit("GHSA-old", SeverityHigh)), read("other", "1.0.0")).
		accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
	inherited.Answered = ans
	if r := Decide(Input{Baseline: graphOf(t, pkgs("dep", "0.9.0", "other", "1.0.0")), HasBaseline: true, Target: baseTarget, Evidence: inherited, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("already-present high advisory must not record: %+v", r.ConfirmedClosureRecords)
	}
	// Bounded publish time with cooldown > 0 -> excluded
	boundedRel := releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 2400).bounded(2400), reading("other", "1.0.0", 2400))
	if r := Decide(Input{Target: baseTarget, Evidence: mkEv(accept(AcceptLocalExact, "dep", "1.0.0")), Releases: boundedRel, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("bounded publish time with cooldown>0 must not record: %+v", r.ConfirmedClosureRecords)
	}
	// No laundering: artifact cleared by AcceptFollowedClosure / AcceptFollowedInstall / AcceptFollowedGrant
	for name, acc := range map[string]Acceptance{
		"followed_closure": {Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}, Causes: []string{}},
		"followed_install": accept(AcceptFollowedInstall, "dep", "1.0.0"),
		"followed_grant":   accept(AcceptFollowedGrant, "dep", "1.0.0"),
	} {
		if r := Decide(Input{Target: baseTarget, Evidence: mkEv(acc), Socket: socketOf(),
			Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}}); len(r.ConfirmedClosureRecords) != 0 {
			t.Errorf("%s must not launder into closure record: %+v", name, r.ConfirmedClosureRecords)
		}
	}
}

// Change D: more than 64 advisories or an advisory identifier outside the closure
// record's grammar must NOT fail the command; it is skipped with an explicit reason.
func TestConfirmedClosureRecordsOverLimitOrBadGrammarSkipped(t *testing.T) {
	target := graphOf(t, pkgs("dep", "1.0.0"))
	// Case 1: 65 high advisories
	var hits []AdvisoryHit
	var ids []string
	for i := 0; i < 65; i++ {
		id := fmt.Sprintf("GHSA-%04d-aaaa-bbbb", i)
		hits = append(hits, hit(id, SeverityHigh))
		ids = append(ids, id)
	}
	ev65 := evidenceOf(read("dep", "1.0.0", hits...)).accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
	ev65.Answered = []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: ids}}
	r := Decide(Input{Target: target, Evidence: ev65, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ev65.Answered}})
	if r.Outcome.Status != "clear" {
		t.Fatalf("65 advisories: command must still clear, got %+v", r.Outcome)
	}
	if len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("65 advisories must not emit ConfirmedClosureRecords: %+v", r.ConfirmedClosureRecords)
	}
	if len(r.SkippedClosureRecords) != 1 || r.SkippedClosureRecords[0].Name != "dep" || !strings.Contains(r.SkippedClosureRecords[0].Reason, "64") {
		t.Fatalf("65 advisories SkippedClosureRecords = %+v", r.SkippedClosureRecords)
	}

	// Case 2: advisory identifier longer than 128 bytes
	longID := "GHSA-" + strings.Repeat("x", 130)
	evLong := evidenceOf(read("dep", "1.0.0", hit(longID, SeverityHigh))).accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
	evLong.Answered = []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{longID}}}
	r = Decide(Input{Target: target, Evidence: evLong, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: evLong.Answered}})
	if r.Outcome.Status != "clear" || len(r.ConfirmedClosureRecords) != 0 || len(r.SkippedClosureRecords) != 1 || !strings.Contains(r.SkippedClosureRecords[0].Reason, "grammar") {
		t.Fatalf("overlong ID: outcome=%+v records=%+v skipped=%+v", r.Outcome, r.ConfirmedClosureRecords, r.SkippedClosureRecords)
	}
}

// Ticket 1711: a pass that rests on a followed closure allowance for one class of an artifact (here the wait) writes no
// record for the same artifact's other class, and an identity that is also resolved from another registry is never recorded.
func TestConfirmedClosureRecordsFollowedWaitAndMixedHosts(t *testing.T) {
	ans := []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1"}}}
	rel := releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 10))
	ev := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(
		Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{}, Causes: []string{"release_too_new"}},
		accept(AcceptLocalExact, "dep", "1.0.0"))
	ev.Answered = ans
	r := Decide(Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: ev, Releases: rel, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}})
	if r.Outcome.Status != "clear" {
		t.Fatalf("outcome = %+v", r.Outcome)
	}
	if len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("a wait cleared by a followed closure allowance must keep the artifact out of the record: %+v", r.ConfirmedClosureRecords)
	}

	mixed := map[string]map[string]any{
		"node_modules/dep":                   entry("dep", "1.0.0"),
		"node_modules/host":                  entry("host", "1.0.0"),
		"node_modules/host/node_modules/dep": with(entry("dep", "1.0.0"), map[string]any{"resolved": "https://mirror.example/dep/-/dep-1.0.0.tgz"}),
	}
	mev := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh)), read("host", "1.0.0")).accepting(accept(AcceptLocalExact, "dep", "1.0.0"),
		Acceptance{Kind: AcceptLocalExact, Name: "dep", Version: "1.0.0", Host: "mirror.example", Advisories: []string{}, Causes: []string{}})
	mev.Answered = ans
	r = Decide(Input{Target: graphWithHosts(t, mixed, Hosts{Registry: []string{"mirror.example"}, PublicEvidence: []string{"mirror.example"}}),
		Evidence: mev, RegistryHosts: []string{"mirror.example"}, Socket: socketOf(),
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}})
	if r.Outcome.Status != "clear" {
		t.Fatalf("mixed hosts: outcome = %+v", r.Outcome)
	}
	if len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("an identity also resolved from another registry must not be recorded: %+v", r.ConfirmedClosureRecords)
	}
}

// G1 (ticket 1711): one table of names and expected answers, read here and by tests/contract/drift.sh against the jq definition both
// programs carry, so that a name cannot pass one reading and not the other.
func TestClosureNameGrammarMatchesTheSharedTable(t *testing.T) {
	raw, err := os.ReadFile("../../tests/lib/closure_names.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var row struct {
			Label string `json:"label"`
			Name  string `json:"name"`
			OK    bool   `json:"ok"`
		}
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("table row %q: %v", line, err)
		}
		rows++
		if got := isValidClosureName(row.Name); got != row.OK {
			t.Errorf("%s: isValidClosureName(%q) = %v, want %v", row.Label, row.Name, got, row.OK)
		}
	}
	if rows < 15 {
		t.Fatalf("the table has %d rows", rows)
	}
}
