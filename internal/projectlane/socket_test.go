package projectlane

import (
	"strings"
	"testing"
)

func sroot(name, version, outcome string) SocketRoot {
	exit := socketGateExit[outcome]
	line := map[string]string{
		SocketClear: "PASS (score=95)", SocketAdverse: "WARN (score=40)", SocketUnavailable: "WARN (socket authentication required)",
		SocketRateLimited: "WARN (socket rate-limited, retry later)", SocketConsentRequired: "CONSENT (fresh release 0d old)",
		SocketPending: "PENDING (fresh release 1.0.0, 0d old — Socket scan not yet complete)", SocketBlocked: "BLOCK (critical supply-chain-risk alert)",
	}[outcome]
	causes := []string{}
	if outcome == SocketBlocked {
		causes = []string{"socket_malware"}
	}
	return SocketRoot{Name: name, Version: version, Outcome: outcome, GateExit: exit, Line: line, Causes: causes}
}

func socketOf(roots ...SocketRoot) *SocketEvidence {
	return &SocketEvidence{SchemaVersion: SocketSchema, Roots: roots, CachedBlocks: []SocketBlock{}, Untied: []SocketUntied{}}
}

func decideSocket(t *testing.T, baseline, target map[string]map[string]any, sock *SocketEvidence, ev Evidence) Report {
	t.Helper()
	in := Input{Target: graphOf(t, target), Evidence: ev, Socket: sock}
	if baseline != nil {
		in.Baseline, in.HasBaseline = graphOf(t, baseline), true
	}
	return Decide(in)
}

// A blocking Socket result already in the cache counts for any artifact of the target graph, named or not; one for an
// identity the target does not carry does not.
func TestACachedBlockCountsForAnyArtifactOfTheTarget(t *testing.T) {
	sock := socketOf()
	sock.CachedBlocks = []SocketBlock{{Name: "dep", Version: "2.0.0", Line: "BLOCK (critical supply-chain-risk alert)"}, {Name: "gone", Version: "1.0.0", Line: "BLOCK (critical supply-chain-risk alert)"}}
	report := decideSocket(t, nil, pkgs("pk", "1.0.0", "dep", "2.0.0"), sock, evidenceOf(read("pk", "1.0.0"), read("dep", "2.0.0")))
	if report.Outcome.Class != ClassMalice || report.Outcome.Exit != ExitBlock {
		t.Fatalf("%+v", report.Outcome)
	}
	if len(report.Malice) != 1 || report.Malice[0].Signal != "socket_block" || report.Malice[0].Name != "dep" {
		t.Fatalf("malice %+v", report.Malice)
	}
	// no standing acceptance clears malice
	cleared := decideSocket(t, nil, pkgs("pk", "1.0.0", "dep", "2.0.0"), sock,
		evidenceOf(read("pk", "1.0.0"), read("dep", "2.0.0")).accepting(accept(AcceptLocalExact, "dep", "2.0.0")))
	if cleared.Outcome.Class != ClassMalice {
		t.Fatalf("an acceptance cleared malice: %+v", cleared.Outcome)
	}
	// a block of a package the baseline already carried is still malice of the target graph
	carried := decideSocket(t, pkgs("dep", "2.0.0"), pkgs("pk", "1.0.0", "dep", "2.0.0"), sock, evidenceOf(read("pk", "1.0.0"), read("dep", "2.0.0")))
	if carried.Outcome.Class != ClassMalice {
		t.Fatalf("%+v", carried.Outcome)
	}
}

// Only the named roots are scored: a root the projected graph does not carry is ignored, and the report lists the roots only.
func TestOnlyNamedRootsCarriedByTheTargetAreJudged(t *testing.T) {
	sock := socketOf(sroot("pk", "1.0.0", SocketAdverse), sroot("elsewhere", "1.0.0", SocketAdverse))
	report := decideSocket(t, nil, pkgs("pk", "1.0.0"), sock, evidenceOf(read("pk", "1.0.0")))
	if len(report.Socket.Roots) != 1 || report.Socket.Roots[0].Name != "pk" {
		t.Fatalf("%+v", report.Socket.Roots)
	}
}

// The classes a decision judges, in their order. Socket has none: what it knows is malware is in the first.
func TestTheClassesAndTheirOrder(t *testing.T) {
	report := Decide(Input{Target: graphOf(t, pkgs("pk", "1.0.0")), Evidence: evidenceOf(read("pk", "1.0.0")), Releases: releasesOf(3, SecurityFixExempt, reading("pk", "1.0.0", 10)), Socket: socketOf(sroot("pk", "1.0.0", SocketRateLimited))})
	order := []string{}
	for _, class := range report.Classes {
		order = append(order, class.Class)
	}
	if strings.Join(order, ",") != "malice,blocking_advisory,adverse_advisory,wait,missing_evidence" || report.Outcome.Class != ClassWait {
		t.Fatalf("class order %v, %+v", order, report.Outcome)
	}
}

func TestReadSocketIsStrict(t *testing.T) {
	good := `{"schema_version":1,"roots":[{"name":"a","version":"1.0.0","outcome":"adverse","gate_exit":10,"line":"WARN (score=40)","causes":["socket_low_score"],"cached":false}],"cached_blocks":[{"name":"b","version":"2.0.0","line":"BLOCK (critical supply-chain-risk alert)"}],"cache_gap":"","untied":[]}`
	if _, err := ReadSocket([]byte(good)); err != nil {
		t.Fatalf("a good document was refused: %v", err)
	}
	for name, doc := range map[string]string{
		"not json":             `nope`,
		"unknown member":       strings.Replace(good, `"cache_gap"`, `"extra":1,"cache_gap"`, 1),
		"repeated member":      strings.Replace(good, `"cache_gap":""`, `"cache_gap":"","cache_gap":"x"`, 1),
		"another schema":       strings.Replace(good, `"schema_version":1`, `"schema_version":2`, 1),
		"unknown outcome":      strings.Replace(good, `"outcome":"adverse"`, `"outcome":"mostly clear"`, 1),
		"exit not the outcome": strings.Replace(good, `"gate_exit":10`, `"gate_exit":0`, 1),
		"bad cause":            strings.Replace(good, `"socket_low_score"`, `"low score"`, 1),
		"line break":           strings.Replace(good, `WARN (score=40)`, `WARN\nPASS`, 1),
		"empty line":           strings.Replace(good, `"line":"WARN (score=40)"`, `"line":""`, 1),
		"missing member":       strings.Replace(good, `,"cached":false`, ``, 1),
		"duplicate root":       strings.Replace(good, `"cached_blocks"`, `"cached_blocks"`, 1) + ` `,
	} {
		if name == "duplicate root" {
			doc = strings.Replace(good, `"roots":[`, `"roots":[{"name":"a","version":"1.0.0","outcome":"clear","gate_exit":0,"line":"PASS (score=95)","causes":[],"cached":false},`, 1)
		}
		if _, err := ReadSocket([]byte(doc)); err == nil {
			t.Errorf("%s: the document was read", name)
		}
	}
}

// A bundled member's public standing comes from its parent: a block cached for it is malice of the target like any other.
func TestACachedBlockCountsForABundledMemberOfTheTarget(t *testing.T) {
	sock := socketOf()
	sock.CachedBlocks = []SocketBlock{{Name: "bund", Version: "1.0.0", Line: "BLOCK (critical supply-chain-risk alert)"}}
	target := map[string]map[string]any{
		"node_modules/b":                   entry("b", "2.0.0"),
		"node_modules/b/node_modules/bund": {"version": "1.0.0", "inBundle": true},
	}
	report := decideSocket(t, nil, target, sock, evidenceOf(read("b", "2.0.0"), read("bund", "1.0.0")))
	if report.Outcome.Class != ClassMalice || report.Outcome.Exit != ExitBlock || len(report.Malice) != 1 || report.Malice[0].Name != "bund" {
		t.Fatalf("%+v / %+v", report.Outcome, report.Malice)
	}
}

// A named operand the projection does not hold is missing evidence of the command (102), after what is known: a block
// still decides first.
func TestAnUntiedOperandIsMissingEvidenceAndAnEstablishedBlockStillDecides(t *testing.T) {
	sock := socketOf()
	sock.Untied = []SocketUntied{{Name: "clean", Version: "2.0.0"}}
	report := decideSocket(t, nil, pkgs("pk", "1.0.0"), sock, evidenceOf(read("pk", "1.0.0")))
	if report.Outcome.Class != ClassMissingEvidence || report.Outcome.Exit != ExitOperator || !strings.Contains(report.Coverage[0].Gap, "socket root not tied: clean@2.0.0") {
		t.Fatalf("%+v / %+v", report.Outcome, report.Coverage)
	}
	sock.CachedBlocks = []SocketBlock{{Name: "pk", Version: "1.0.0", Line: "BLOCK (critical supply-chain-risk alert)"}}
	if blocked := decideSocket(t, nil, pkgs("pk", "1.0.0"), sock, evidenceOf(read("pk", "1.0.0"))); blocked.Outcome.Class != ClassMalice {
		t.Fatalf("%+v", blocked.Outcome)
	}
	for name, doc := range map[string]string{
		"untied missing": `{"schema_version":1,"roots":[],"cached_blocks":[],"cache_gap":""}`,
		"untied bad row": `{"schema_version":1,"roots":[],"cached_blocks":[],"cache_gap":"","untied":[{"name":"x"}]}`,
	} {
		if _, err := ReadSocket([]byte(doc)); err == nil {
			t.Errorf("%s: the document was read", name)
		}
	}
}

// A root the operator's settings leave out of Socket's scope is clear to the decision and was not looked at: the report says so, with the
// setting. The lines are the auditor's.
func TestARootNobodyAskedSocketAboutIsNotScored(t *testing.T) {
	for line, want := range map[string]string{
		"SKIP (outside Socket scope: release 400d old, beyond install.socket.fresh_window_days=7)": UnscoredAge,
		"SKIP (release age beyond the Socket fresh window)":                                        UnscoredAge,
		"SKIP (disabled by install.socket.mode=never)":                                             UnscoredMode,
		"SKIP (outside Socket scope: npm not in install.socket.ecosystems)":                        UnscoredEcosystem,
		"SKIP (Socket has no Maven tier)":                                                          UnscoredEcosystem,
		"SKIP (socket CLI not available)":                                                          "",
		"PASS (score=95); 1.0.1 outside Socket scope (release age)":                                "",
	} {
		root := sroot("pk", "1.0.0", SocketClear)
		root.Line = line
		report := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(root), evidenceOf(read("pk", "1.0.0")))
		if got := report.Socket.Roots[0].Unscored; got != want || report.Outcome.Exit != 0 {
			t.Errorf("%s: %q, exit %d", line, got, report.Outcome.Exit)
		}
	}
	cached := sroot("pk", "1.0.0", SocketClear)
	cached.Line, cached.Cached = "SKIP (release age beyond the Socket fresh window)", true
	if got := unscored(cached); got != "" {
		t.Errorf("a cached result is one: %q", got)
	}
}

// No result but known malware holds the command back, and nothing but a clear result is recorded.
func TestSocketInformsAndOnlyMalwareBlocks(t *testing.T) {
	target := pkgs("pk", "1.0.0", "dep", "2.0.0")
	ev := evidenceOf(read("pk", "1.0.0"), read("dep", "2.0.0"))
	informs := func(root, introduced SocketRoot) *SocketEvidence {
		sock := socketOf(root)
		sock.Introduced, sock.CacheGap = []SocketRoot{introduced}, "denied"
		return sock
	}
	clear := sroot("dep", "2.0.0", SocketClear)
	for outcome := range socketGateExit {
		if outcome == SocketBlocked {
			continue
		}
		root := decideSocket(t, nil, target, informs(sroot("pk", "1.0.0", outcome), clear), ev)
		if root.Outcome.Status != "clear" || len(root.Outstanding) > 0 || len(root.Wanted) > 0 || len(root.Coverage) > 0 || root.Unjudged {
			t.Errorf("a named %s: %+v, wanted %v, gaps %v", outcome, root.Outcome, root.Wanted, root.Coverage)
		}
		if recorded := len(root.Records) == 1; recorded != (outcome == SocketClear) {
			t.Errorf("a named %s: records %v", outcome, root.Records)
		}
		dependency := decideSocket(t, nil, target, informs(sroot("pk", "1.0.0", SocketClear), sroot("dep", "2.0.0", outcome)), ev)
		if dependency.Outcome.Status != "clear" || len(dependency.Socket.Introduced) != 1 || len(dependency.Records) != 1 {
			t.Errorf("a dependency %s: %+v, %+v, records %v", outcome, dependency.Outcome, dependency.Socket, dependency.Records)
		}
	}
	for name, sock := range map[string]*SocketEvidence{
		"a named package": informs(sroot("pk", "1.0.0", SocketBlocked), clear),
		"a dependency":    informs(sroot("pk", "1.0.0", SocketClear), sroot("dep", "2.0.0", SocketBlocked)),
	} {
		report := decideSocket(t, nil, target, sock, ev)
		if report.Outcome.Class != ClassMalice || report.Outcome.Exit != ExitBlock || len(report.Malice) != 1 {
			t.Errorf("known malware in %s: %+v, %v", name, report.Outcome, report.Malice)
		}
	}
	elsewhere := decideSocket(t, nil, target, informs(clear, sroot("gone", "1.0.0", SocketBlocked)), ev)
	if elsewhere.Outcome.Status != "clear" {
		t.Errorf("a package the target does not hold: %+v", elsewhere.Outcome)
	}
}

// An answer about an advisory says nothing about what Socket found: with a finding nobody was asked about, no record is written.
func TestAConfirmedRootWithASocketFindingIsNotRecorded(t *testing.T) {
	ev := evidenceOf(read("pk", "1.0.0", hit("GHSA-1", "high")))
	ev.Answered = []Answered{{Name: "pk", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1"}}}
	ev = ev.accepting(accept(AcceptLocalExact, "pk", "1.0.0"))
	for outcome, want := range map[string]int{SocketClear: 1, SocketAdverse: 0, SocketPending: 0} {
		report := decideSocket(t, nil, pkgs("pk", "1.0.0"), socketOf(sroot("pk", "1.0.0", outcome)), ev)
		if report.Outcome.Status != "clear" || len(report.ConfirmedRecords) != want {
			t.Errorf("%s: %+v, records %v", outcome, report.Outcome, report.ConfirmedRecords)
		}
	}
}
