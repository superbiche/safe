package relais

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

const (
	testNow  = "2026-01-08T12:00:00Z"
	oldPub   = "2025-01-01T00:00:00Z"
	youngPub = "2026-01-08T00:00:00Z" // 12 hours before testNow
	scopedID = "DEMO-2026-0001"
	aliasID  = "CVE-2026-0001"
)

// scenario is one synthetic npm update, measured by the real cidelta.Observe.
type scenario struct {
	base, head map[string]string // node_modules path -> name@version
	readings   map[string]*cidelta.IdentityReading
	policy     Policy
	now        string
	evaluated  string
	captured   string
	headSnap   string
}

// fixScenario replaces an indirect vulnerable demo-child 2.0.0 by the
// 12-hour-old 2.0.1 at the same nested place, on the emergency tier.
func fixScenario() *scenario {
	child := "node_modules/demo-parent/node_modules/demo-child"
	s := &scenario{
		base:     map[string]string{"node_modules/demo-parent": "demo-parent@1.0.0", child: "demo-child@2.0.0"},
		head:     map[string]string{"node_modules/demo-parent": "demo-parent@1.0.0", child: "demo-child@2.0.1"},
		readings: map[string]*cidelta.IdentityReading{},
		policy: Policy{
			Tier: TierEmergency, CooldownDays: 7, Ecosystem: cidelta.EcosystemNPM,
			Name: "demo-child", From: "2.0.0", To: "2.0.1", Advisory: scopedID,
			ExposureAt: "2026-01-08T06:00:00Z",
		},
		now: testNow, evaluated: testNow, captured: testNow, headSnap: "snap-1",
	}
	s.reading("demo-parent@1.0.0", oldPub)
	s.reading("demo-child@2.0.0", oldPub, hit(scopedID, "critical", aliasID))
	s.reading("demo-child@2.0.1", youngPub)
	return s
}

func immediateScenario(announced, disclosed string) *scenario {
	s := fixScenario()
	s.policy.Tier, s.policy.ExposureAt = TierImmediate, ""
	s.policy.AnnouncedFor, s.policy.DisclosedAt = announced, disclosed
	return s
}

func hit(id, severity string, aliases ...string) cidelta.AdvisoryHit {
	return cidelta.AdvisoryHit{ID: id, Severity: severity, Aliases: append([]string{}, aliases...)}
}

func (s *scenario) reading(id, published string, hits ...cidelta.AdvisoryHit) *cidelta.IdentityReading {
	at := strings.LastIndex(id, "@")
	r := &cidelta.IdentityReading{
		Ecosystem: cidelta.EcosystemNPM, Name: id[:at], Version: id[at+1:], PublishedAt: &published,
		Signals: cidelta.SignalReadings{
			OSV:       cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: append([]cidelta.AdvisoryHit{}, hits...)},
			Grype:     cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}},
			Socket:    cidelta.SocketSignal{Status: cidelta.CoverageComplete, Finding: cidelta.SocketFindingClear, Reasons: []string{}},
			Blocklist: cidelta.BlocklistSignal{Status: cidelta.CoverageComplete, Reasons: []string{}},
		},
	}
	s.readings[id] = r
	return r
}

// update adds a change of another package at its own place.
func (s *scenario) update(name, from, to, published string, hits ...cidelta.AdvisoryHit) {
	s.base["node_modules/"+name] = name + "@" + from
	s.head["node_modules/"+name] = name + "@" + to
	s.reading(name+"@"+from, oldPub)
	s.reading(name+"@"+to, published, hits...)
}

// resident adds an unchanged occurrence.
func (s *scenario) resident(path, id string, hits ...cidelta.AdvisoryHit) *cidelta.IdentityReading {
	s.base[path], s.head[path] = id, id
	if r := s.readings[id]; r != nil {
		return r
	}
	return s.reading(id, oldPub, hits...)
}

func lockfile(t *testing.T, places map[string]string) []byte {
	t.Helper()
	pkgs := map[string]any{"": map[string]any{"name": "example", "version": "1.0.0"}}
	for path, id := range places {
		at := strings.LastIndex(id, "@")
		sum := make([]byte, 64)
		copy(sum, id)
		entry := map[string]any{
			"version":   id[at+1:],
			"resolved":  "https://registry.invalid/" + id[:at] + "-" + id[at+1:] + ".tgz",
			"integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum),
		}
		if !strings.HasSuffix(path, "node_modules/"+id[:at]) {
			entry["name"] = id[:at]
		}
		pkgs[path] = entry
	}
	raw, err := json.Marshal(map[string]any{"name": "example", "version": "1.0.0", "lockfileVersion": 3, "packages": pkgs})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func instant(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := cidelta.ParseUTCInstant(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (s *scenario) input(t *testing.T) Input {
	t.Helper()
	base, head := lockfile(t, s.base), lockfile(t, s.head)
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	ev := cidelta.Evidence{
		SchemaVersion: cidelta.EvidenceSchemaVersion, Ecosystem: cidelta.EcosystemNPM,
		BaseSHA256: sum(base), HeadSHA256: sum(head), EvaluatedAt: s.evaluated,
		Producer:         cidelta.Producer{Name: "synthetic-sas", RunID: "run-1"},
		AdvisorySnapshot: cidelta.AdvisorySnapshot{BaseID: "snap-1", HeadID: s.headSnap, CapturedAt: s.captured},
		Identities:       []cidelta.IdentityReading{},
	}
	for _, places := range []map[string]string{s.base, s.head} {
		for _, id := range places {
			r := s.readings[id]
			if r == nil {
				continue
			}
			dup := false
			for _, have := range ev.Identities {
				dup = dup || (have.Name == r.Name && have.Version == r.Version)
			}
			if !dup {
				ev.Identities = append(ev.Identities, *r)
			}
		}
	}
	delta, err := cidelta.Observe(cidelta.Options{
		BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: s.evaluated, Evidence: &ev, EvidenceProvided: true,
		RegistryHosts: []string{"registry.invalid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return Input{Delta: delta, Evidence: ev, Now: instant(t, s.now), Policy: s.policy}
}

func mustPlan(t *testing.T, in Input) Report {
	t.Helper()
	rep, err := Plan(in)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	return rep
}

func (s *scenario) plan(t *testing.T) Report { t.Helper(); return mustPlan(t, s.input(t)) }

func change(t *testing.T, rep Report, name string) Change {
	t.Helper()
	for _, c := range rep.Changes {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no change for %s: %+v", name, rep.Changes)
	return Change{}
}

func has(t *testing.T, what string, list []string, want string) {
	t.Helper()
	if !contains(list, want) {
		t.Errorf("%s = %v, want %q", what, list, want)
	}
}

func eq(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %v, want %v", what, got, want)
	}
}

func str(s *string) string {
	if s == nil {
		return "<nil>"
	}
	return *s
}

func TestEmergencyIndirectFixSkipsReleaseAge(t *testing.T) {
	for _, advisory := range []string{scopedID, aliasID, strings.ToLower(aliasID)} {
		s := fixScenario()
		s.policy.Advisory = advisory
		rep := s.plan(t)
		c := change(t, rep, "demo-child")
		eq(t, "status", rep.Status, StatusReady)
		eq(t, "state", rep.State, StateOpen)
		eq(t, "exception", rep.Exception.Status, ExceptionEligible)
		eq(t, "covers", rep.Exception.Covers, []string{"node_modules/demo-parent/node_modules/demo-child"})
		eq(t, "action", c.Action, ActionProceed)
		eq(t, "age exception", c.AgeException, ExceptionApplied)
		eq(t, "release age due", str(c.ReleaseAgeDueAt), "2026-01-15T00:00:00Z")
		eq(t, "started", str(rep.Timing.StartedAt), "2026-01-08T06:00:00Z")
		eq(t, "deadline", str(rep.Timing.Deadline), "2026-01-11T06:00:00Z")
		eq(t, "effective", rep.Effective.Status, EffectiveUnverified)
		eq(t, "mitigation", rep.Mitigation.Status, MitigationNotNeeded)
	}
}

func TestRoutineWaitsForReleaseAge(t *testing.T) {
	s := fixScenario()
	s.policy.Tier, s.policy.ExposureAt = TierRoutine, ""
	rep := s.plan(t)
	c := change(t, rep, "demo-child")
	eq(t, "status", rep.Status, StatusWaiting)
	eq(t, "exception", rep.Exception.Status, ExceptionNotApplicable)
	eq(t, "wait", *c.WaitSeconds, int64(6*24*3600+12*3600))
	eq(t, "not before", str(rep.Prepared.NotBefore), "2026-01-15T00:00:00Z")

	// The boundary instant itself is old enough.
	s.now, s.evaluated, s.captured = "2026-01-15T00:00:00Z", "2026-01-15T00:00:00Z", "2026-01-15T00:00:00Z"
	eq(t, "status at boundary", s.plan(t).Status, StatusReady)

	s = fixScenario()
	s.policy = Policy{Tier: TierRoutine, Ecosystem: cidelta.EcosystemNPM}
	rep = s.plan(t)
	eq(t, "zero cooldown", rep.Status, StatusReady)
	eq(t, "target", rep.Target.Status, TargetNone)
	eq(t, "effective", rep.Effective.Status, EffectiveNotApplicable)
}

func TestOtherYoungChangeWaitsIndependently(t *testing.T) {
	s := fixScenario()
	s.update("demo-other", "1.0.0", "1.0.1", youngPub)
	rep := s.plan(t)
	eq(t, "status", rep.Status, StatusWaiting)
	eq(t, "target action", change(t, rep, "demo-child").Action, ActionProceed)
	other := change(t, rep, "demo-other")
	eq(t, "other action", other.Action, ActionWait)
	eq(t, "other exception", other.AgeException, ExceptionNotApplicable)
	eq(t, "not before", str(rep.Prepared.NotBefore), "2026-01-15T00:00:00Z")
	has(t, "mitigation", rep.Mitigation.Reasons, "fix_not_before_deadline")
}

func TestMitigationCoversAnAdvisoryBeyondTheNamedPackage(t *testing.T) {
	for _, tier := range []string{TierImmediate, TierEmergency} {
		for _, removeCopy := range []bool{false, true} {
			name := tier
			if removeCopy {
				name += "/one_of_two_copies_removed"
			}
			t.Run(name, func(t *testing.T) {
				s := fixScenario()
				if tier == TierImmediate {
					s = immediateScenario("", "2026-01-08T06:00:00Z")
				}
				s.policy.Advisory = "DEMO-2026-9999"
				other := "demo-fork@1.0.0"
				s.resident("node_modules/demo-fork", other, hit("DEMO-2026-9998", "high", s.policy.Advisory))
				if removeCopy {
					s.base["node_modules/demo-parent/node_modules/demo-fork"] = other
				}
				rep := s.plan(t)
				eq(t, "state", rep.State, StateOpen)
				eq(t, "status", rep.Status, StatusUnavailable)
				has(t, "reason", rep.Prepared.Reasons, "baseline_not_affected")
				eq(t, "exception", rep.Exception.Status, ExceptionIneligible)
				eq(t, "mitigation", rep.Mitigation.Status, MitigationRecommended)
				has(t, "mitigation reason", rep.Mitigation.Reasons, "verify_other_exposure")
			})
		}
	}
}

func TestAdvisoryOnlyOnANewCandidateDoesNotClaimExistingExposure(t *testing.T) {
	s := fixScenario()
	s.policy.Advisory = "DEMO-2026-9999"
	s.reading("demo-child@2.0.1", youngPub, hit(s.policy.Advisory, "low"))
	rep := s.plan(t)
	eq(t, "state", rep.State, StateOpen)
	eq(t, "mitigation", rep.Mitigation.Status, MitigationNotApplicable)
	eq(t, "exception", rep.Exception.Status, ExceptionIneligible)
}

func TestExceptionRefused(t *testing.T) {
	cases := map[string]struct {
		edit   func(*scenario)
		reason string
	}{
		"candidate still affected": {func(s *scenario) {
			s.reading("demo-child@2.0.1", youngPub, hit(scopedID, "critical"))
		}, "candidate_still_affected"},
		"candidate affected under an alias": {func(s *scenario) {
			s.reading("demo-child@2.0.1", youngPub, hit(aliasID, "critical"))
		}, "candidate_still_affected"},
		"another occurrence still affected": {func(s *scenario) {
			s.resident("node_modules/demo-child", "demo-child@2.0.0")
		}, "other_occurrence_still_affected"},
		"another package affected under an alias": {func(s *scenario) {
			s.resident("node_modules/demo-fork", "demo-fork@1.0.0", hit(aliasID, "high"))
		}, "advisory_remains_elsewhere"},
		"npm alias of the affected package": {func(s *scenario) {
			s.resident("node_modules/child-alias", "demo-child@2.0.0")
		}, "other_occurrence_still_affected"},
		"advisory not observed": {func(s *scenario) {
			s.policy.Advisory = "DEMO-2026-9999"
		}, "advisory_not_observed"},
		"baseline not affected by this advisory": {func(s *scenario) {
			s.resident("node_modules/demo-fork", "demo-fork@1.0.0", hit("DEMO-2026-0002", "high"))
			s.policy.Advisory = "DEMO-2026-0002"
		}, "baseline_not_affected"},
		"coverage gap on a resident identity": {func(s *scenario) {
			r := s.resident("node_modules/demo-fork", "demo-fork@1.0.0")
			r.Signals.OSV.Status, r.Signals.OSV.Reason = cidelta.CoverageMissing, "timeout"
		}, "evidence_coverage_gap"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := fixScenario()
			tc.edit(s)
			s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
			rep := s.plan(t)
			eq(t, "exception", rep.Exception.Status, ExceptionIneligible)
			eq(t, "covers", rep.Exception.Covers, []string{})
			has(t, "exception reasons", rep.Exception.Reasons, tc.reason)
			if a := change(t, rep, "demo-child").Action; a == ActionProceed {
				t.Errorf("young target must not proceed without the exception")
			}
			eq(t, "effective", rep.Effective.Status, EffectiveUnverified)
			eq(t, "state", rep.State, StateOpen)
		})
	}
}

func TestAddedOrMovedCopyIsNotTheScopedReplacement(t *testing.T) {
	s := fixScenario()
	delete(s.head, "node_modules/demo-parent/node_modules/demo-child")
	s.head["node_modules/demo-child"] = "demo-child@2.0.1"
	rep := s.plan(t)
	eq(t, "target", rep.Target.Status, TargetNotInDelta)
	eq(t, "status", rep.Status, StatusUnavailable)
	eq(t, "action", change(t, rep, "demo-child").Action, ActionWait)
	has(t, "mitigation", rep.Mitigation.Reasons, "fix_unavailable")
}

func TestHarmfulFindingsBlock(t *testing.T) {
	malware := hit("MAL-2026-1", "critical")
	malware.Malware = true
	cases := map[string]func(*scenario){
		"malware on the candidate":  func(s *scenario) { s.reading("demo-child@2.0.1", youngPub, malware) },
		"malware on a resident":     func(s *scenario) { s.resident("node_modules/demo-fork", "demo-fork@1.0.0", malware) },
		"new high advisory":         func(s *scenario) { s.reading("demo-child@2.0.1", youngPub, hit("DEMO-2026-0003", "high")) },
		"new unreadable severity":   func(s *scenario) { s.reading("demo-child@2.0.1", youngPub, hit("DEMO-2026-0003", "unknown")) },
		"new critical on neighbour": func(s *scenario) { s.update("demo-other", "1.0.0", "1.0.1", oldPub, hit("DEMO-2026-0003", "critical")) },
		"blocklisted resident": func(s *scenario) {
			b := &s.resident("node_modules/demo-fork", "demo-fork@1.0.0").Signals.Blocklist
			b.Matched, b.Reasons = true, []string{"listed"}
		},
		"adverse socket finding": func(s *scenario) {
			k := &s.readings["demo-child@2.0.1"].Signals.Socket
			k.Finding, k.Reasons = cidelta.SocketFindingAdverse, []string{"obfuscated"}
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			s := fixScenario()
			edit(s)
			s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
			rep := s.plan(t)
			eq(t, "status", rep.Status, StatusBlocked)
			eq(t, "state", rep.State, StateOpen)
			eq(t, "exception", rep.Exception.Status, ExceptionIneligible)
			eq(t, "effective", rep.Effective.Status, EffectiveRejected)
			has(t, "mitigation", rep.Mitigation.Reasons, "fix_blocked")
			want := ActionHold
			if name == "new critical on neighbour" {
				want = ActionWait // blocked itself, the target keeps its release age
				eq(t, "neighbour action", change(t, rep, "demo-other").Action, ActionHold)
			}
			eq(t, "target action", change(t, rep, "demo-child").Action, want)
		})
	}
}

func TestExistingAndBelowHighAdvisoriesDoNotStopTheFix(t *testing.T) {
	s := fixScenario()
	existing := hit("DEMO-2026-0004", "critical")
	s.reading("demo-child@2.0.0", oldPub, hit(scopedID, "critical"), existing)
	s.reading("demo-child@2.0.1", youngPub, existing, hit("DEMO-2026-0005", "moderate"))
	s.resident("node_modules/demo-fork", "demo-fork@1.0.0", hit("DEMO-2026-0006", "critical"))
	rep := s.plan(t)
	eq(t, "status", rep.Status, StatusReady)
	eq(t, "exception", rep.Exception.Status, ExceptionEligible)
	c := change(t, rep, "demo-child")
	eq(t, "introduced", c.IntroducedAdvisories, []string{"DEMO-2026-0005"})
	has(t, "change reasons", c.Reasons, "introduced_below_high_advisory")
}

func TestEvidenceProblemsAreIncomplete(t *testing.T) {
	cases := map[string]struct {
		edit   func(*scenario)
		tamper func(*Input)
		reason string
	}{
		"stale evidence":      {edit: func(s *scenario) { s.now = "2026-01-09T12:00:01Z" }, reason: "stale_evidence"},
		"stale snapshot":      {edit: func(s *scenario) { s.captured = "2026-01-07T11:59:59Z" }, reason: "stale_advisory_snapshot"},
		"future evidence":     {edit: func(s *scenario) { s.now = "2026-01-08T11:59:59Z" }, reason: "evidence_from_future"},
		"future publication":  {edit: func(s *scenario) { s.reading("demo-child@2.0.1", "2026-01-09T00:00:00Z") }, reason: "delta_unmeasured"},
		"future exposure":     {edit: func(s *scenario) { s.policy.ExposureAt = "2026-01-08T13:00:00Z" }, reason: "exposure_at_in_future"},
		"two snapshots":       {edit: func(s *scenario) { s.headSnap = "snap-2" }, reason: "advisory_snapshot_not_common"},
		"candidate unread":    {edit: func(s *scenario) { delete(s.readings, "demo-child@2.0.1") }, reason: "change_unmeasured"},
		"baseline unread":     {edit: func(s *scenario) { delete(s.readings, "demo-child@2.0.0") }, reason: "change_unmeasured"},
		"no publication time": {edit: func(s *scenario) { s.readings["demo-child@2.0.1"].PublishedAt = nil }, reason: "change_unmeasured"},
		"signal skipped": {edit: func(s *scenario) {
			s.readings["demo-child@2.0.1"].Signals.Grype = cidelta.AdvisorySignal{Status: cidelta.CoverageSkipped, Reason: "off", Advisories: []cidelta.AdvisoryHit{}}
		}, reason: "delta:signal_skipped:grype"},
		"delta of another head":     {tamper: func(in *Input) { in.Delta.HeadSHA256 = strings.Repeat("0", 64) }, reason: "evidence_head_sha256_mismatch"},
		"delta of another producer": {tamper: func(in *Input) { in.Delta.Evidence.Producer.RunID = "run-2" }, reason: "evidence_producer_mismatch"},
		"delta hides an advisory": {tamper: func(in *Input) {
			for i := range in.Evidence.Identities {
				if r := &in.Evidence.Identities[i]; r.Version == "2.0.1" {
					r.Signals.OSV.Advisories = []cidelta.AdvisoryHit{hit("DEMO-2026-0007", "high")}
				}
			}
		}, reason: "change_unmeasured"},
		"unsafe source":     {tamper: func(in *Input) { in.Delta.Introduced[0].SourceStatus = cidelta.SourceUnsafe }, reason: "change_unmeasured"},
		"missing integrity": {tamper: func(in *Input) { in.Delta.Introduced[0].Integrity = "" }, reason: "change_unmeasured"},
		"duplicate place": {tamper: func(in *Input) {
			in.Delta.Introduced = append(in.Delta.Introduced, in.Delta.Introduced[0])
		}, reason: "duplicate_change_path"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := fixScenario()
			s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
			if tc.edit != nil {
				tc.edit(s)
			}
			in := s.input(t)
			if tc.tamper != nil {
				tc.tamper(&in)
			}
			rep := mustPlan(t, in)
			eq(t, "status", rep.Status, StatusIncomplete)
			eq(t, "exception", rep.Exception.Status, ExceptionIneligible)
			eq(t, "effective", rep.Effective.Status, EffectiveUnverified)
			has(t, "reasons", rep.Reasons, tc.reason)
			has(t, "mitigation", rep.Mitigation.Reasons, "fix_not_verifiable")
			for _, c := range rep.Changes {
				eq(t, "change action", c.Action, ActionInvestigate)
			}
		})
	}
}

func TestImmediateTiming(t *testing.T) {
	const early, late = "2026-01-08T10:00:00Z", "2026-01-08T18:00:00Z"
	cases := map[string]struct {
		announced, disclosed string
		phase, reason        string
	}{
		"announced ahead":               {late, "", PhasePrepare, "awaiting_public_disclosure"},
		"announced time passed":         {early, "", PhasePrepare, "announced_time_passed_without_disclosure"},
		"disclosed early":               {late, early, PhaseRespond, "disclosed_before_announcement"},
		"disclosed late":                {early, "2026-01-08T11:00:00Z", PhaseRespond, "disclosed_after_announcement"},
		"disclosed without notice":      {"", early, PhaseRespond, "unscheduled_disclosure"},
		"disclosed at the current time": {"", testNow, PhaseRespond, "unscheduled_disclosure"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rep := immediateScenario(tc.announced, tc.disclosed).plan(t)
			c := change(t, rep, "demo-child")
			eq(t, "phase", rep.Timing.Phase, tc.phase)
			has(t, "timing reasons", rep.Timing.Reasons, tc.reason)
			if tc.phase == PhasePrepare {
				eq(t, "status", rep.Status, StatusPreparing)
				eq(t, "action", c.Action, ActionPrepare)
				eq(t, "exception", rep.Exception.Status, ExceptionPendingDisclosure)
				eq(t, "mitigation", rep.Mitigation.Status, MitigationPrepare)
				eq(t, "started", str(rep.Timing.StartedAt), "<nil>")
				return
			}
			eq(t, "status", rep.Status, StatusReady)
			eq(t, "action", c.Action, ActionProceed)
			eq(t, "started", str(rep.Timing.StartedAt), tc.disclosed)
		})
	}

	t.Run("future disclosure never starts the response", func(t *testing.T) {
		rep := immediateScenario("", late).plan(t)
		eq(t, "phase", rep.Timing.Phase, PhasePrepare)
		eq(t, "status", rep.Status, StatusIncomplete)
		has(t, "reasons", rep.Reasons, "disclosed_at_in_future")
	})
	t.Run("notice releases no change, whatever its age", func(t *testing.T) {
		s := immediateScenario(late, "")
		s.policy.CooldownDays = 0
		s.update("demo-other", "1.0.0", "1.0.1", oldPub)
		for _, c := range s.plan(t).Changes {
			eq(t, c.Name, c.Action, ActionPrepare)
		}
	})
}

func TestNoFixCandidateRecommendsMitigation(t *testing.T) {
	for name, s := range map[string]*scenario{
		"emergency": fixScenario(),
		"immediate": immediateScenario("", "2026-01-08T10:00:00Z"),
	} {
		t.Run(name, func(t *testing.T) {
			s.policy.To = ""
			s.head = s.base
			rep := s.plan(t)
			eq(t, "status", rep.Status, StatusUnavailable)
			eq(t, "state", rep.State, StateOpen)
			eq(t, "target", rep.Target.Status, TargetAbsent)
			eq(t, "changes", rep.Changes, []Change{})
			eq(t, "mitigation", rep.Mitigation, Mitigation{Status: MitigationRecommended, Reasons: []string{"fix_unavailable"}})
		})
	}
}

func TestImmediateFixHeldBackRecommendsMitigation(t *testing.T) {
	s := immediateScenario("", "2026-01-08T10:00:00Z")
	s.update("demo-other", "1.0.0", "1.0.1", youngPub)
	rep := s.plan(t)
	eq(t, "status", rep.Status, StatusWaiting)
	has(t, "mitigation", rep.Mitigation.Reasons, "fix_not_immediate")
}

func TestEmergencyCeiling(t *testing.T) {
	s := fixScenario()
	s.policy.ExposureAt = "2026-01-05T12:00:00Z" // exactly 72 hours
	eq(t, "at the ceiling", s.plan(t).Mitigation.Status, MitigationNotNeeded)
	s.policy.ExposureAt = "2026-01-05T11:59:59Z"
	rep := s.plan(t)
	has(t, "timing", rep.Timing.Reasons, "deadline_passed")
	has(t, "mitigation", rep.Mitigation.Reasons, "deadline_passed")
	eq(t, "state", rep.State, StateOpen)
}

func TestScriptsAlwaysNeedReview(t *testing.T) {
	s := fixScenario()
	s.policy.Scripts = []string{"demo-child"}
	rep := s.plan(t)
	eq(t, "status", rep.Status, StatusNeedsReview)
	eq(t, "exception", rep.Exception.Status, ExceptionEligible)
	eq(t, "action", change(t, rep, "demo-child").Action, ActionReviewScripts)

	// Repeated execution of an unchanged package, with and without changes.
	s.policy.Scripts = []string{"demo-parent"}
	eq(t, "unchanged package", s.plan(t).Status, StatusNeedsReview)
	s = fixScenario()
	s.head = s.base
	s.policy = Policy{Tier: TierRoutine, Ecosystem: cidelta.EcosystemNPM, Scripts: []string{"demo-parent"}}
	eq(t, "no changes", s.plan(t).Status, StatusNeedsReview)
}

func TestEffectiveOnlyFromServiceObservation(t *testing.T) {
	cases := map[string]struct {
		s                  *scenario
		observed, verified string
		status, reason     string
	}{
		"verified":                   {fixScenario(), "2.0.1", "2026-01-08T11:00:00Z", EffectiveVerified, ""},
		"none":                       {fixScenario(), "", "", EffectiveUnverified, "no_service_observation"},
		"old version still serving":  {fixScenario(), "2.0.0", "2026-01-08T11:00:00Z", EffectiveMismatch, "observed_version_mismatch"},
		"future":                     {fixScenario(), "2.0.1", "2026-01-08T13:00:00Z", EffectiveUnverified, "verified_at_in_future"},
		"before the exposure":        {fixScenario(), "2.0.1", "2026-01-08T05:00:00Z", EffectiveUnverified, "verified_before_response"},
		"before the publication":     {fixScenario(), "2.0.1", "2026-01-07T05:00:00Z", EffectiveUnverified, "verified_before_publication"},
		"after immediate disclosure": {immediateScenario("", "2026-01-08T10:00:00Z"), "2.0.1", "2026-01-08T11:00:00Z", EffectiveVerified, ""},
		"before public disclosure":   {immediateScenario("2026-01-08T18:00:00Z", ""), "2.0.1", "2026-01-08T11:00:00Z", EffectiveUnverified, "awaiting_public_disclosure"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			tc.s.policy.ObservedVersion, tc.s.policy.VerifiedAt = tc.observed, tc.verified
			rep := tc.s.plan(t)
			eq(t, "effective", rep.Effective.Status, tc.status)
			if tc.status == EffectiveVerified {
				eq(t, "status", rep.Status, StatusEffective)
				eq(t, "state", rep.State, StateClosed)
				eq(t, "prepared stays separate", rep.Prepared.Status, StatusReady)
				eq(t, "mitigation", rep.Mitigation.Status, MitigationNotNeeded)
				return
			}
			has(t, "reasons", rep.Effective.Reasons, tc.reason)
			eq(t, "state", rep.State, StateOpen)
		})
	}

	s := fixScenario()
	s.policy.ExposureAt = "2026-01-05T06:00:00Z"
	s.policy.ObservedVersion, s.policy.VerifiedAt = "2.0.1", "2026-01-08T11:00:00Z"
	rep := s.plan(t)
	eq(t, "late fix", rep.Effective.Status, EffectiveVerified)
	has(t, "late fix", rep.Effective.Reasons, "verified_after_deadline")
}

// The Composer case reuses the synthetic cidelta fixtures.
func TestComposer(t *testing.T) {
	read := func(name string) []byte {
		raw, err := os.ReadFile("../cidelta/testdata/composer/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	plan := func(evidence string) Report {
		ev, err := cidelta.ParseEvidence(read(evidence))
		if err != nil {
			t.Fatal(err)
		}
		delta, err := cidelta.Observe(cidelta.Options{
			BaseBytes: read("before.lock"), HeadBytes: read("after.lock"), BaseProvided: true, HeadProvided: true,
			EvaluatedAt: testNow, Evidence: &ev, EvidenceProvided: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		var from, to string
		for _, row := range delta.Introduced {
			if row.Name == "example/app-lib" {
				from, to = *row.Previous, row.Version
			}
		}
		return mustPlan(t, Input{Delta: delta, Evidence: ev, Now: instant(t, testNow), Policy: Policy{
			Tier: TierEmergency, CooldownDays: 7, Ecosystem: cidelta.EcosystemComposer, Name: "Example/App-Lib",
			From: from, To: to, Advisory: "DEMO-PHP-001", ExposureAt: "2026-01-08T06:00:00Z",
		}})
	}

	rep := plan("evidence-complete.json")
	eq(t, "exception", rep.Exception.Status, ExceptionEligible)
	eq(t, "target action", change(t, rep, "example/app-lib").Action, ActionProceed)
	eq(t, "young dev package", change(t, rep, "example/test-kit").Action, ActionWait)

	// cidelta keeps an unsupported signal as a gap, and so does the plan.
	rep = plan("evidence-socket-unsupported.json")
	eq(t, "status", rep.Status, StatusIncomplete)
	has(t, "reasons", rep.Reasons, "delta:signal_unsupported:socket")
}

func TestSocketScopeAndMalware(t *testing.T) {
	s := fixScenario()
	for _, reading := range s.readings {
		reading.Signals.Socket = cidelta.SocketSignal{Status: cidelta.CoverageSkipped, Reason: "disabled", Finding: cidelta.SocketFindingNone, Reasons: []string{}}
	}
	in := s.input(t)
	eq(t, "consumer requires Socket", mustPlan(t, in).Status, StatusIncomplete)
	in.SocketDisabled = true
	rep := mustPlan(t, in)
	eq(t, "both configurations skip Socket", rep.Status, StatusReady)
	has(t, "still disclosed", rep.Reasons, "socket_skipped_by_both_policies")
	eq(t, "raw finding remains unmeasured", rep.Changes[0].Finding, cidelta.FindingUnmeasured)
	r := s.readings["demo-parent@1.0.0"]
	r.Signals.Socket.Status = cidelta.CoverageMissing
	in = s.input(t)
	in.SocketDisabled = true
	eq(t, "outage is not a skip", mustPlan(t, in).Status, StatusIncomplete)
	r.Signals.Socket.Reasons = []string{cidelta.SocketKnownMalware}
	r.Signals.Socket.Finding = cidelta.SocketFindingAdverse
	in = s.input(t)
	in.SocketDisabled = true
	eq(t, "malware on unchanged package", mustPlan(t, in).Status, StatusBlocked)
}

func TestReportContract(t *testing.T) {
	s := fixScenario()
	s.update("demo-other", "1.0.0", "1.0.1", youngPub)
	in := s.input(t)
	before, _ := json.Marshal(in)
	first, _ := json.Marshal(mustPlan(t, in))
	for i, j := 0, len(in.Evidence.Identities)-1; i < j; i, j = i+1, j-1 {
		ids := in.Evidence.Identities
		ids[i], ids[j] = ids[j], ids[i]
	}
	second, _ := json.Marshal(mustPlan(t, in))
	eq(t, "independent of evidence order", string(second), string(first))
	for i, j := 0, len(in.Evidence.Identities)-1; i < j; i, j = i+1, j-1 {
		ids := in.Evidence.Identities
		ids[i], ids[j] = ids[j], ids[i]
	}
	after, _ := json.Marshal(in)
	eq(t, "input untouched", string(after), string(before))

	in.Policy.Enforce = true
	enforced := mustPlan(t, in)
	eq(t, "enforcement", enforced.Enforcement, "enforce")
	eq(t, "enforced fix", change(t, enforced, "demo-child").Action, ActionWait)
	eq(t, "enforced mitigation", enforced.Mitigation.Status, MitigationRecommended)
	has(t, "enforced reason", enforced.Exception.Reasons, "security_fix_cooldown_enforced")

	var doc any
	if err := json.Unmarshal(first, &doc); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case bool:
			t.Errorf("%s is a boolean: the report must carry no yes/no authorization", path)
		case map[string]any:
			for k, x := range v {
				walk(path+"."+k, x)
			}
		case []any:
			for _, x := range v {
				walk(path+"[]", x)
			}
		}
	}
	walk("report", doc)
	eq(t, "authority", doc.(map[string]any)["authority"], any("none"))
	eq(t, "schema", doc.(map[string]any)["schema_version"], any(float64(1)))
}

func TestInvalidInput(t *testing.T) {
	policies := map[string]func(*Policy){
		"unknown tier":                   func(p *Policy) { p.Tier = "urgent" },
		"negative cooldown":              func(p *Policy) { p.CooldownDays = -1 },
		"cooldown too long":              func(p *Policy) { p.CooldownDays = MaxCooldownDays + 1 },
		"unknown ecosystem":              func(p *Policy) { p.Ecosystem = "cargo" },
		"no name":                        func(p *Policy) { p.Name = "" },
		"no from":                        func(p *Policy) { p.From = "" },
		"no advisory":                    func(p *Policy) { p.Advisory = "" },
		"malformed advisory":             func(p *Policy) { p.Advisory = "a b" },
		"to equals from":                 func(p *Policy) { p.To = p.From },
		"no exposure":                    func(p *Policy) { p.ExposureAt = "" },
		"offset time":                    func(p *Policy) { p.ExposureAt = "2026-01-08T06:00:00+01:00" },
		"disclosure on emergency":        func(p *Policy) { p.DisclosedAt = testNow },
		"exposure on routine":            func(p *Policy) { p.Tier = TierRoutine },
		"immediate without a time":       func(p *Policy) { p.Tier, p.ExposureAt = TierImmediate, "" },
		"observation without a time":     func(p *Policy) { p.ObservedVersion = "2.0.1" },
		"verification without a version": func(p *Policy) { p.VerifiedAt = testNow },
		"malformed script name":          func(p *Policy) { p.Scripts = []string{"a b"} },
		"duplicate script name":          func(p *Policy) { p.Scripts = []string{"demo", "demo"} },
	}
	for name, edit := range policies {
		t.Run(name, func(t *testing.T) {
			s := fixScenario()
			edit(&s.policy)
			if _, err := Plan(s.input(t)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	inputs := map[string]func(*Input){
		"zero clock":        func(in *Input) { in.Now = time.Time{} },
		"foreign delta":     func(in *Input) { in.Delta.SchemaVersion++ },
		"invalid evidence":  func(in *Input) { in.Evidence.BaseSHA256 = "x" },
		"repeated identity": func(in *Input) { in.Evidence.Identities = append(in.Evidence.Identities, in.Evidence.Identities[0]) },
	}
	for name, edit := range inputs {
		t.Run(name, func(t *testing.T) {
			in := fixScenario().input(t)
			edit(&in)
			if _, err := Plan(in); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestParsePolicy(t *testing.T) {
	want := fixScenario().policy
	want.Scripts = []string{"demo-child"}
	raw, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "round trip", got, want)
	for name, doc := range map[string]string{
		"unknown member":  `{"tier":"routine","ecosystem":"npm","approved":true}`,
		"repeated member": `{"tier":"routine","tier":"routine","ecosystem":"npm"}`,
		"member case":     `{"Tier":"routine","ecosystem":"npm"}`,
		"two documents":   `{"tier":"routine","ecosystem":"npm"}{}`,
		"null":            `null`,
		"empty":           ``,
	} {
		if _, err := ParsePolicy([]byte(doc)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestFullLockSignalHoldsDeployment(t *testing.T) {
	for _, status := range []string{cidelta.StatusObserved, cidelta.StatusUnmeasured} {
		in := fixScenario().input(t)
		in.Delta.Status = status
		in.Delta.Finding = cidelta.FindingAdverse
		in.Delta.Reasons = []string{"same_version_integrity_changed"}
		if status == cidelta.StatusUnmeasured {
			in.Delta.Reasons = append(in.Delta.Reasons, "signal_missing:grype")
		}
		in.Policy.ObservedVersion, in.Policy.VerifiedAt = "2.0.1", testNow
		d := mustPlan(t, in)
		eq(t, "status", d.Status, StatusBlocked)
		eq(t, "state", d.State, StateOpen)
		has(t, "reason", d.Reasons, "same_version_integrity_changed")
	}
}

func TestDeploymentMembershipKeepsEverySurvivingCopy(t *testing.T) {
	s := fixScenario()
	s.base["node_modules/other"] = "other@1.0.0"
	s.reading("other@1.0.0", oldPub, hit(aliasID, "critical", scopedID))
	in := s.input(t)
	in.Presence = &cidelta.Presence{
		Base: map[projectlane.Identity]bool{{Name: "demo-child", Version: "2.0.0"}: true, {Name: "other", Version: "1.0.0"}: true},
		Head: map[projectlane.Identity]bool{{Name: "demo-child", Version: "2.0.1"}: true},
	}
	eq(t, "removed", mustPlan(t, in).Status, StatusReady)
	// A previous path left but a second copy of this identity is present.
	// A removal alone cannot establish that the identity is absent.
	in.Presence.Head[projectlane.Identity{Name: "other", Version: "1.0.0"}] = true
	d := mustPlan(t, in)
	has(t, "reason", d.Reasons, "advisory_remains_elsewhere")
	eq(t, "exception", d.Exception.Status, ExceptionIneligible)
	delete(in.Presence.Head, projectlane.Identity{Name: "other", Version: "1.0.0"})
	delete(in.Presence.Base, projectlane.Identity{Name: "demo-child", Version: "2.0.0"})
	eq(t, "contradictory baseline", mustPlan(t, in).Status, StatusIncomplete)
}
