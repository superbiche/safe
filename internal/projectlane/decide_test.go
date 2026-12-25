package projectlane

import (
	"reflect"
	"strings"
	"testing"
)

func hit(id, severity string) AdvisoryHit { return AdvisoryHit{ID: id, Severity: severity} }
func lowImpact(id, severity string) AdvisoryHit {
	return AdvisoryHit{ID: id, Severity: severity, LowImpact: true}
}
func mal(id string) AdvisoryHit {
	return AdvisoryHit{ID: id, Severity: SeverityCritical, Malware: true}
}

func read(name, version string, hits ...AdvisoryHit) IdentityEvidence {
	return IdentityEvidence{Name: name, Version: version, Coverage: CoverageComplete, Advisories: orEmpty(hits)}
}

func gap(name, version string, hits ...AdvisoryHit) IdentityEvidence {
	return IdentityEvidence{Name: name, Version: version, Coverage: CoverageMissing, Gap: "OSV batch query failed", Advisories: orEmpty(hits)}
}

func orEmpty(hits []AdvisoryHit) []AdvisoryHit {
	if hits == nil {
		return []AdvisoryHit{}
	}
	return hits
}

func evidenceOf(identities ...IdentityEvidence) Evidence {
	return Evidence{
		SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{SeverityCritical}},
		Identities: identities, Blocklist: []BlocklistHit{}, Acceptances: []Acceptance{},
	}
}

func (e Evidence) blocklisted(names ...string) Evidence {
	for _, name := range names {
		e.Blocklist = append(e.Blocklist, BlocklistHit{Name: name, Reason: "operator blocklist"})
	}
	return e
}

func (e Evidence) accepting(acceptances ...Acceptance) Evidence {
	e.Acceptances = append(e.Acceptances, acceptances...)
	return e
}

func (e Evidence) blocking(severities ...string) Evidence {
	e.Policy.BlockSeverities = severities
	return e
}

func accept(kind, name, version string, advisories ...string) Acceptance {
	if advisories == nil {
		advisories = []string{}
	}
	return Acceptance{Kind: kind, Name: name, Version: version, Host: DefaultRegistryHost, Advisories: advisories}
}

type outcomeWant struct {
	status, class string
	exit          int
}

func TestDecide(t *testing.T) {
	cases := []struct {
		name             string
		baseline, target map[string]map[string]any
		noBaseline       bool
		baselineError    string
		evidence         Evidence
		want             outcomeWant
		check            func(t *testing.T, r Report)
	}{
		{name: "an update that fixes a critical passes and reports the fix",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.1.0"),
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical")), read("p", "1.1.0")),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.Fixed) != 1 || r.Advisories.Fixed[0].ID != "GHSA-a" || r.Advisories.Fixed[0].Severity != "critical" {
					t.Fatalf("fixed = %+v", r.Advisories.Fixed)
				}
			}},
		{name: "an advisory still present on a bumped package never gates",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.1.0"),
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical")), read("p", "1.1.0", hit("GHSA-a", "critical"))),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.AlreadyPresent) != 1 || !r.Advisories.AlreadyPresent[0].ExposureChanged ||
					len(r.Advisories.Introduced) != 0 {
					t.Fatalf("advisories = %+v", r.Advisories)
				}
			}},
		{name: "an advisory present at one version stays present when a second version is added",
			baseline: pkgs("p", "1.0.0"),
			target: map[string]map[string]any{
				"node_modules/p":                entry("p", "1.0.0"),
				"node_modules/q":                entry("q", "1.0.0"),
				"node_modules/q/node_modules/p": entry("p", "1.0.1"),
			},
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical")), read("p", "1.0.1", hit("GHSA-a", "critical")), read("q", "1.0.0")),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				present := r.Advisories.AlreadyPresent
				if len(present) != 1 || !reflect.DeepEqual(present[0].VersionsBefore, []string{"1.0.0"}) ||
					!reflect.DeepEqual(present[0].VersionsAfter, []string{"1.0.0", "1.0.1"}) ||
					present[0].OccurrencesBefore != 1 || present[0].OccurrencesAfter != 2 || !present[0].ExposureChanged {
					t.Fatalf("already present = %+v", present)
				}
			}},
		{name: "an unchanged advisory is not flagged as changed exposure",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.0.0"),
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "high"))),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.AlreadyPresent) != 1 || r.Advisories.AlreadyPresent[0].ExposureChanged {
					t.Fatalf("already present = %+v", r.Advisories.AlreadyPresent)
				}
			}},
		{name: "a new critical blocks",
			baseline: pkgs("a", "1.0.0"), target: pkgs("a", "1.0.0", "p", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), read("p", "1.0.0", hit("GHSA-a", "critical"))),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "a new high is adverse",
			baseline: pkgs("a", "1.0.0"), target: pkgs("a", "1.0.0", "p", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), read("p", "1.0.0", hit("GHSA-a", "high"))),
			want:     outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "a new unreadable severity is adverse",
			target:     pkgs("p", "1.0.0"),
			evidence:   evidenceOf(read("p", "1.0.0", hit("GHSA-a", "unknown"))),
			noBaseline: true,
			want:       outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "low impact on a development dependency informs, whatever the severity",
			target:     map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"dev": true})},
			evidence:   evidenceOf(read("p", "1.0.0", lowImpact("GHSA-a", "critical"), lowImpact("GHSA-b", "high"), hit("GHSA-c", "low"))),
			noBaseline: true,
			want:       outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				var classes []string
				for _, item := range r.Advisories.Introduced {
					classes = append(classes, item.ID+" "+item.Class)
				}
				if !reflect.DeepEqual(classes, []string{"GHSA-a development", "GHSA-b development", "GHSA-c below_high"}) {
					t.Fatalf("introduced = %v", classes)
				}
			}},
		{name: "another weakness on a development dependency gates",
			target:   map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"dev": true})},
			evidence: evidenceOf(read("p", "1.0.0", lowImpact("GHSA-a", "high"), hit("GHSA-b", "high"))), noBaseline: true,
			want: outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "low impact on a dependency that ships gates",
			target: pkgs("p", "1.0.0"), evidence: evidenceOf(read("p", "1.0.0", lowImpact("GHSA-a", "critical"))), noBaseline: true,
			want: outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "low impact on a version that ships elsewhere in the tree gates",
			target: map[string]map[string]any{
				"node_modules/q":                entry("q", "1.0.0"),
				"node_modules/q/node_modules/p": entry("p", "1.0.0"),
				"node_modules/p":                with(entry("p", "1.0.0"), map[string]any{"dev": true}),
			},
			evidence: evidenceOf(read("q", "1.0.0"), read("p", "1.0.0", lowImpact("GHSA-a", "high"))), noBaseline: true,
			want: outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "a known-malware record on a development dependency blocks",
			target:   map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"dev": true})},
			evidence: evidenceOf(read("p", "1.0.0", mal("MAL-1"))), noBaseline: true,
			want: outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "a new moderate informs and never gates",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "moderate"), hit("GHSA-b", "low"))),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				for _, item := range r.Advisories.Introduced {
					if item.Class != AdvisoryBelowHigh || !item.Cleared {
						t.Fatalf("introduced = %+v", r.Advisories.Introduced)
					}
				}
				if len(r.Advisories.Introduced) != 2 {
					t.Fatalf("introduced = %+v", r.Advisories.Introduced)
				}
			}},
		{name: "block_severities widens what blocks",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "high"))).blocking(SeverityCritical, SeverityHigh),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "an empty block set leaves a critical adverse, not blocking",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))).blocking(),
			want:     outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "an introduced finding alongside a fix is refused",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.1.0"),
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-old", "critical")), read("p", "1.1.0", hit("GHSA-new", "critical"))),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.Fixed) != 1 || r.Advisories.Fixed[0].ID != "GHSA-old" ||
					len(r.Advisories.Introduced) != 1 || r.Advisories.Introduced[0].ID != "GHSA-new" {
					t.Fatalf("advisories = %+v", r.Advisories)
				}
			}},
		{name: "aliased package is judged under its real name",
			target:     map[string]map[string]any{"node_modules/al": with(entry("real", "1.0.0"), map[string]any{"name": "real"})},
			noBaseline: true,
			evidence:   evidenceOf(read("real", "1.0.0", hit("GHSA-a", "critical"))),
			want:       outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},

		// Missing evidence.
		{name: "missing coverage on the target side is missing evidence",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.1.0"),
			evidence: evidenceOf(read("p", "1.0.0"), gap("p", "1.1.0")),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator}},
		{name: "missing coverage on the baseline side is missing evidence",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.1.0"),
			evidence: evidenceOf(gap("p", "1.0.0"), read("p", "1.1.0")),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator},
			check: func(t *testing.T, r Report) {
				if len(r.Coverage) != 1 || !reflect.DeepEqual(r.Coverage[0].Sides, []string{"baseline"}) {
					t.Fatalf("coverage = %+v", r.Coverage)
				}
			}},
		{name: "an identity with no reading at all is missing, never clean",
			target: pkgs("p", "1.0.0"), noBaseline: true, evidence: evidenceOf(),
			want: outcomeWant{"stopped", ClassMissingEvidence, ExitOperator}},
		{name: "a block read from the part that was read still stands",
			baseline: pkgs("a", "1.0.0"), target: pkgs("a", "1.0.0", "p", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), gap("p", "1.0.0", hit("GHSA-a", "critical"))),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock},
			check: func(t *testing.T, r Report) {
				if len(r.Coverage) != 1 || len(r.Advisories.Introduced) != 1 {
					t.Fatalf("report = %+v", r)
				}
			}},
		{name: "an advisory the unread part of the baseline might hold is not called introduced",
			baseline: map[string]map[string]any{
				"node_modules/p":                entry("p", "1.0.0"),
				"node_modules/q":                entry("q", "1.0.0"),
				"node_modules/q/node_modules/p": entry("p", "2.0.0"),
			},
			target:   pkgs("p", "3.0.0"),
			evidence: evidenceOf(read("p", "1.0.0"), gap("p", "2.0.0"), read("p", "3.0.0", hit("GHSA-a", "critical")), read("q", "1.0.0")),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.Introduced) != 0 {
					t.Fatalf("introduced = %+v", r.Advisories.Introduced)
				}
			}},
		{name: "an advisory the read part of the baseline holds is already present",
			baseline: map[string]map[string]any{
				"node_modules/p":                entry("p", "1.0.0"),
				"node_modules/q":                entry("q", "1.0.0"),
				"node_modules/q/node_modules/p": entry("p", "2.0.0"),
			},
			target:   pkgs("p", "3.0.0"),
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical")), gap("p", "2.0.0"), read("p", "3.0.0", hit("GHSA-a", "critical")), read("q", "1.0.0")),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator},
			check: func(t *testing.T, r Report) {
				if len(r.Advisories.AlreadyPresent) != 1 || len(r.Advisories.Introduced) != 0 {
					t.Fatalf("advisories = %+v", r.Advisories)
				}
			}},
		{name: "missing coverage of a package the command removes is not owed",
			baseline: pkgs("a", "1.0.0", "gone", "1.0.0"), target: pkgs("a", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), gap("gone", "1.0.0")),
			want:     outcomeWant{"clear", "", 0}},
		{name: "a baseline that cannot be read is missing evidence, never an empty baseline",
			target: pkgs("p", "1.0.0"), baselineError: "read: permission denied",
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator},
			check: func(t *testing.T, r Report) {
				if r.Baseline.Source != "unreadable" || len(r.Advisories.Introduced) != 0 {
					t.Fatalf("report = %+v", r)
				}
			}},

		// Malice.
		{name: "a blocklist hit on a target package is malice",
			baseline: pkgs("a", "1.0.0"), target: pkgs("a", "1.0.0", "evil", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), read("evil", "1.0.0")).blocklisted("evil"),
			want:     outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "a blocklist hit on a removed package does not block",
			baseline: pkgs("a", "1.0.0", "evil", "1.0.0"), target: pkgs("a", "1.0.0"),
			evidence: evidenceOf(read("a", "1.0.0"), read("evil", "1.0.0")).blocklisted("evil"),
			want:     outcomeWant{"clear", "", 0}},
		{name: "a blocklist hit on a package already in the baseline is still malice",
			baseline: pkgs("evil", "1.0.0"), target: pkgs("evil", "1.0.0"),
			evidence: evidenceOf(read("evil", "1.0.0")).blocklisted("evil"),
			want:     outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "a known-malware record without a score on an untouched package blocks",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.0.0"),
			evidence: evidenceOf(read("p", "1.0.0", mal("MAL-2026-1"))),
			want:     outcomeWant{"stopped", ClassMalice, ExitBlock},
			check: func(t *testing.T, r Report) {
				if len(r.Malice) != 1 || r.Malice[0].Signal != "malware_record" || r.Malice[0].ID != "MAL-2026-1" ||
					!reflect.DeepEqual(r.Malice[0].Versions, []string{"1.0.0"}) {
					t.Fatalf("malice = %+v", r.Malice)
				}
				if len(r.Advisories.AlreadyPresent) != 0 || len(r.Advisories.Introduced) != 0 {
					t.Fatalf("a malware record is not a differential advisory: %+v", r.Advisories)
				}
			}},
		{name: "malice is read whatever the advisory reading's coverage",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(gap("p", "1.0.0", mal("MAL-2026-1"))),
			want:     outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "malice is read when the baseline cannot be read",
			target: pkgs("p", "1.0.0"), baselineError: "unreadable",
			evidence: evidenceOf(read("p", "1.0.0")).blocklisted("p"),
			want:     outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "malware on a package the command removes does not block",
			baseline: pkgs("p", "1.0.0"), target: pkgs("q", "1.0.0"),
			evidence: evidenceOf(read("p", "1.0.0", mal("MAL-2026-1")), read("q", "1.0.0")),
			want:     outcomeWant{"clear", "", 0}},
		{name: "malice is never cleared by a standing acceptance",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", mal("MAL-2026-1"))).accepting(
				accept(AcceptLocalExact, "p", "1.0.0"), accept(AcceptFollowedGrant, "p", "1.0.0")),
			want: outcomeWant{"stopped", ClassMalice, ExitBlock}},

		// Standing acceptances.
		{name: "a local exact approval clears a blocking advisory",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))).accepting(accept(AcceptLocalExact, "p", "1.0.0")),
			want:     outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				if got := r.Advisories.Introduced[0]; !got.Cleared || !reflect.DeepEqual(got.ClearedBy, []string{AcceptLocalExact}) {
					t.Fatalf("introduced = %+v", got)
				}
			}},
		{name: "a followed install allowance does not clear a blocking advisory",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))).accepting(accept(AcceptFollowedInstall, "p", "1.0.0")),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "a followed grant does not clear a blocking advisory",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))).accepting(accept(AcceptFollowedGrant, "p", "1.0.0")),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "a followed advisory override covering every blocking advisory clears it",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"), hit("GHSA-b", "critical"))).accepting(
				accept(AcceptFollowedOverride, "p", "1.0.0", "GHSA-a", "GHSA-b")),
			want: outcomeWant{"clear", "", 0}},
		{name: "a followed advisory override missing one blocking advisory clears none",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"), hit("GHSA-b", "critical"))).accepting(
				accept(AcceptFollowedOverride, "p", "1.0.0", "GHSA-a")),
			want: outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "a followed advisory override must also cover a blocking advisory that was already present",
			baseline: pkgs("p", "1.0.0"), target: pkgs("p", "1.0.0", "q", "1.0.0"),
			evidence: evidenceOf(read("p", "1.0.0"), read("q", "1.0.0", hit("GHSA-a", "critical"))).accepting(
				accept(AcceptFollowedOverride, "q", "1.0.0")),
			want: outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "an acceptance of another version, host or name clears nothing",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical"))).accepting(
				accept(AcceptLocalExact, "p", "1.0.1"), accept(AcceptLocalExact, "q", "1.0.0"),
				Acceptance{Kind: AcceptLocalExact, Name: "p", Version: "1.0.0", Host: "other.example", Advisories: []string{}}),
			want: outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "every authority of the adverse row clears an adverse advisory",
			target: pkgs("p", "1.0.0", "q", "1.0.0", "r", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(
				read("p", "1.0.0", hit("GHSA-a", "high")), read("q", "1.0.0", hit("GHSA-b", "high")), read("r", "1.0.0", hit("GHSA-c", "high")),
			).accepting(accept(AcceptLocalExact, "p", "1.0.0"), accept(AcceptFollowedGrant, "q", "1.0.0"), accept(AcceptFollowedInstall, "r", "1.0.0")),
			want: outcomeWant{"clear", "", 0}},
		{name: "an advisory override does not clear an adverse advisory",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "high"))).accepting(accept(AcceptFollowedOverride, "p", "1.0.0", "GHSA-a")),
			want:     outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "accepting one class never accepts another",
			target: pkgs("p", "1.0.0", "q", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0", hit("GHSA-a", "critical")), read("q", "1.0.0", hit("GHSA-b", "high"))).accepting(
				accept(AcceptLocalExact, "p", "1.0.0")),
			want: outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},
		{name: "an acceptance clears none of a missing reading",
			target: pkgs("p", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(gap("p", "1.0.0", hit("GHSA-a", "critical"))).accepting(accept(AcceptLocalExact, "p", "1.0.0")),
			want:     outcomeWant{"stopped", ClassMissingEvidence, ExitOperator}},

		// Precedence.
		{name: "precedence is malice, blocking, adverse, missing",
			target: pkgs("m", "1.0.0", "b", "1.0.0", "a", "1.0.0", "x", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("m", "1.0.0", mal("MAL-1")), read("b", "1.0.0", hit("GHSA-b", "critical")),
				read("a", "1.0.0", hit("GHSA-a", "high")), gap("x", "1.0.0")),
			want: outcomeWant{"stopped", ClassMalice, ExitBlock},
			check: func(t *testing.T, r Report) {
				got := []string{}
				for _, class := range r.Classes {
					if class.Outstanding != 1 {
						t.Fatalf("class %s outstanding = %d", class.Class, class.Outstanding)
					}
					got = append(got, class.Class)
				}
				want := []string{ClassMalice, ClassBlockingAdvisory, ClassAdverseAdvisory, ClassMissingEvidence}
				if !reflect.DeepEqual(got, want) {
					t.Fatalf("classes = %v, want %v", got, want)
				}
			}},
		{name: "the first class left decides the exit",
			target: pkgs("a", "1.0.0", "x", "1.0.0"), noBaseline: true,
			evidence: evidenceOf(read("a", "1.0.0", hit("GHSA-a", "high")), gap("x", "1.0.0")),
			want:     outcomeWant{"stopped", ClassAdverseAdvisory, ExitPolicy}},

		// Bindability.
		{name: "a graph safe cannot bind is refused whatever else is clear",
			target:     map[string]map[string]any{"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"integrity": nil})},
			noBaseline: true,
			evidence:   evidenceOf(read("p", "1.0.0")),
			want:       outcomeWant{"unbound", "", ExitOperator},
			check: func(t *testing.T, r Report) {
				if r.Bindability.Bound || len(r.Bindability.Unbound) != 1 {
					t.Fatalf("bindability = %+v", r.Bindability)
				}
			}},
		{name: "a malice signal is decided before a graph safe cannot bind",
			target: map[string]map[string]any{
				"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"integrity": nil}),
				"node_modules/m": entry("m", "1.0.0"),
			},
			noBaseline: true,
			evidence:   evidenceOf(read("p", "1.0.0"), read("m", "1.0.0", mal("MAL-2026-2"))),
			want:       outcomeWant{"stopped", ClassMalice, ExitBlock}},
		{name: "a blocking advisory is decided before a graph safe cannot bind",
			target: map[string]map[string]any{
				"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"integrity": nil}),
				"node_modules/c": entry("c", "1.0.0"),
			},
			noBaseline: true,
			evidence:   evidenceOf(read("p", "1.0.0"), read("c", "1.0.0", hit("GHSA-c", "critical"))),
			want:       outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
		{name: "an adverse advisory does not hide a graph safe cannot bind",
			target: map[string]map[string]any{
				"node_modules/p": with(entry("p", "1.0.0"), map[string]any{"integrity": nil}),
				"node_modules/h": entry("h", "1.0.0"),
			},
			noBaseline: true,
			evidence:   evidenceOf(read("p", "1.0.0"), read("h", "1.0.0", hit("GHSA-h", "high"))),
			want:       outcomeWant{"unbound", "", ExitOperator}},
		{name: "a clean graph from an empty baseline is clear and introduces everything",
			target: pkgs("p", "1.0.0"), noBaseline: true, evidence: evidenceOf(read("p", "1.0.0")),
			want: outcomeWant{"clear", "", 0},
			check: func(t *testing.T, r Report) {
				if r.Baseline.Source != "empty" || len(r.Difference.Introduced) != 1 {
					t.Fatalf("report = %+v", r)
				}
			}},
		{name: "a bundled entry is judged under its own public identity",
			target: map[string]map[string]any{
				"node_modules/p":                 entry("p", "1.0.0"),
				"node_modules/p/node_modules/in": {"version": "2.0.0", "inBundle": true},
			}, noBaseline: true,
			evidence: evidenceOf(read("p", "1.0.0"), read("in", "2.0.0", hit("GHSA-a", "critical"))),
			want:     outcomeWant{"stopped", ClassBlockingAdvisory, ExitBlock}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := Input{Target: graphOf(t, tc.target), Evidence: tc.evidence, BaselineError: tc.baselineError}
			if tc.baselineError == "" && !tc.noBaseline {
				input.HasBaseline = true
				input.Baseline = graphOf(t, tc.baseline)
			}
			report := Decide(input)
			got := outcomeWant{report.Outcome.Status, report.Outcome.Class, report.Outcome.Exit}
			if got != tc.want {
				t.Fatalf("outcome = %+v, want %+v\nreport = %+v", got, tc.want, report)
			}
			if tc.check != nil {
				tc.check(t, report)
			}
		})
	}
}

func TestDecideIsDeterministic(t *testing.T) {
	target := pkgs("a", "1.0.0", "b", "1.0.0", "c", "1.0.0")
	evidence := evidenceOf(read("a", "1.0.0", hit("GHSA-1", "high"), hit("GHSA-2", "critical")),
		read("b", "1.0.0", hit("GHSA-3", "moderate")), gap("c", "1.0.0"))
	first := Decide(Input{Target: graphOf(t, target), Evidence: evidence})
	for i := 0; i < 20; i++ {
		if again := Decide(Input{Target: graphOf(t, target), Evidence: evidence}); !reflect.DeepEqual(first, again) {
			t.Fatalf("Decide is not deterministic:\n%+v\n%+v", first, again)
		}
	}
}

func TestFollowedClosureAllowanceClearingRules(t *testing.T) {
	closureAdv := func(name, version string, advs ...string) Acceptance {
		return Acceptance{Kind: AcceptFollowedClosure, Name: name, Version: version, Host: DefaultRegistryHost, Advisories: advs, Causes: []string{}}
	}
	closureWait := func(name, version string) Acceptance {
		return Acceptance{Kind: AcceptFollowedClosure, Name: name, Version: version, Host: DefaultRegistryHost, Advisories: []string{}, Causes: []string{"release_too_new"}}
	}

	// (a) Clears listed high advisory on unnamed dep.
	r := Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(closureAdv("dep", "1.0.0", "GHSA-1")),
		Socket:   socketOf(),
	})
	if r.Outcome.Status != "clear" || !reflect.DeepEqual(r.Advisories.Introduced[0].ClearedBy, []string{AcceptFollowedClosure}) {
		t.Fatalf("(a) listed advisory: outcome=%+v adv=%+v", r.Outcome, r.Advisories.Introduced)
	}

	// (b) Does NOT clear an unseen second high advisory on the same dep; outstanding lists only the unseen one.
	r = Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh), hit("GHSA-2", SeverityHigh))).accepting(closureAdv("dep", "1.0.0", "GHSA-1")),
		Socket:   socketOf(),
	})
	if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassAdverseAdvisory ||
		len(r.Outstanding) != 1 || !reflect.DeepEqual(r.Outstanding[0].Items[0].Advisories, []string{"GHSA-2"}) {
		t.Fatalf("(b) unseen advisory: outcome=%+v outstanding=%+v", r.Outcome, r.Outstanding)
	}

	// (c) Clears cooldown wait iff release_too_new is in causes; advisory-only closure does NOT clear wait.
	young := releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 10))
	r = Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0")).accepting(closureWait("dep", "1.0.0")),
		Releases: young,
		Socket:   socketOf(),
	})
	if r.Outcome.Status != "clear" || !reflect.DeepEqual(r.Cooldown.Waits[0].ClearedBy, []string{AcceptFollowedClosure}) {
		t.Fatalf("(c) wait with release_too_new: outcome=%+v waits=%+v", r.Outcome, r.Cooldown.Waits)
	}
	r = Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0")).accepting(closureAdv("dep", "1.0.0", "GHSA-1")),
		Releases: young,
		Socket:   socketOf(),
	})
	if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassWait {
		t.Fatalf("(c) advisory-only closure cleared wait: %+v", r.Outcome)
	}

	// (d) NEVER clears a named root (neither via Socket.Roots nor Releases.Root), even when Socket is clear.
	r = Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(closureAdv("dep", "1.0.0", "GHSA-1")),
		Socket:   socketOf(sroot("dep", "1.0.0", SocketClear)),
	})
	if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassAdverseAdvisory {
		t.Fatalf("(d) named root (Socket.Roots) cleared by closure allowance: %+v", r.Outcome)
	}
	youngRoot := releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 10).root())
	r = Decide(Input{
		Target:   graphOf(t, pkgs("dep", "1.0.0")),
		Evidence: evidenceOf(read("dep", "1.0.0")).accepting(closureWait("dep", "1.0.0")),
		Releases: youngRoot,
		Socket:   socketOf(),
	})
	if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassWait {
		t.Fatalf("(d) named root (Releases.Root) wait cleared by closure allowance: %+v", r.Outcome)
	}

	// (e) NEVER clears any Socket outcome (adverse, consent_required, pending).
	for _, out := range []string{SocketAdverse, SocketConsentRequired, SocketPending} {
		r = Decide(Input{
			Target:   graphOf(t, pkgs("dep", "1.0.0")),
			Evidence: evidenceOf(read("dep", "1.0.0")).accepting(Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}, Causes: []string{"release_too_new"}}),
			Socket:   socketOf(sroot("dep", "1.0.0", out)),
		})
		if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassSocketRoot {
			t.Fatalf("(e) socket %s cleared by closure allowance: %+v", out, r.Outcome)
		}
	}

	// (f) NEVER clears blocking advisory, malice, missing evidence, or non-default host.
	if r = Decide(Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: evidenceOf(read("dep", "1.0.0", hit("GHSA-c", SeverityCritical))).accepting(closureAdv("dep", "1.0.0", "GHSA-c")), Socket: socketOf()}); r.Outcome.Class != ClassBlockingAdvisory {
		t.Fatalf("(f) blocking advisory cleared: %+v", r.Outcome)
	}
	if r = Decide(Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: evidenceOf(read("dep", "1.0.0", mal("MAL-1"))).accepting(closureAdv("dep", "1.0.0", "GHSA-1")), Socket: socketOf()}); r.Outcome.Class != ClassMalice {
		t.Fatalf("(f) malice cleared: %+v", r.Outcome)
	}
	if r = Decide(Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: evidenceOf(gap("dep", "1.0.0")).accepting(closureAdv("dep", "1.0.0", "GHSA-1")), Socket: socketOf()}); r.Outcome.Class != ClassMissingEvidence {
		t.Fatalf("(f) missing evidence cleared: %+v", r.Outcome)
	}
	mirrorTarget := map[string]map[string]any{"node_modules/dep": with(entry("dep", "1.0.0"), map[string]any{"resolved": "https://mirror.example/dep/-/dep-1.0.0.tgz"})}
	if r = Decide(Input{
		Target:        graphWithHosts(t, mirrorTarget, Hosts{Registry: []string{"mirror.example"}, PublicEvidence: []string{"mirror.example"}}),
		RegistryHosts: []string{"mirror.example"},
		Evidence:      evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: "mirror.example", Advisories: []string{"GHSA-1"}, Causes: []string{}}),
		Socket:        socketOf(),
	}); r.Outcome.Class != ClassAdverseAdvisory {
		t.Fatalf("(f) non-default host cleared: %+v", r.Outcome)
	}

	// (g) Bundled member: cleared ONLY by closure allowance on covering artifact, never on bundled member name.
	bundled := bundledGraph("cover", "inner")
	bundEv := evidenceOf(read("cover", "2.0.0"), read("inner", "2.0.0", hit("GHSA-b", SeverityHigh)))
	if r = Decide(Input{Target: graphOf(t, bundled), Evidence: bundEv.accepting(closureAdv("inner", "2.0.0", "GHSA-b")), Socket: socketOf()}); r.Outcome.Status == "clear" {
		t.Fatalf("(g) closure allowance on bundled member cleared covering bytes: %+v", r.Outcome)
	}
	if r = Decide(Input{Target: graphOf(t, bundled), Evidence: bundEv.accepting(closureAdv("cover", "2.0.0", "GHSA-b")), Socket: socketOf()}); r.Outcome.Status != "clear" {
		t.Fatalf("(g) closure allowance on covering artifact did not clear: %+v", r.Outcome)
	}
}

func TestReadAcceptancesFollowedClosureValidation(t *testing.T) {
	good := `{"schema_version":1,"acceptances":[{"kind":"followed_closure_allowance","name":"dep","version":"1.0.0","host":"registry.npmjs.org","advisories":["GHSA-1"],"causes":["release_too_new"]}]}`
	got, err := ReadAcceptances([]byte(good))
	if err != nil || len(got) != 1 || got[0].Kind != AcceptFollowedClosure {
		t.Fatalf("good: %+v err=%v", got, err)
	}
	// Wait-only and advisory-only both valid
	if _, err := ReadAcceptances([]byte(strings.Replace(good, `["GHSA-1"]`, `[]`, 1))); err != nil {
		t.Fatalf("wait-only: %v", err)
	}
	if _, err := ReadAcceptances([]byte(strings.Replace(good, `["release_too_new"]`, `[]`, 1))); err != nil {
		t.Fatalf("advisory-only: %v", err)
	}
	var tooMany []string
	for i := 0; i < 65; i++ {
		tooMany = append(tooMany, `"GHSA-`+strings.Repeat("x", 4)+`-`+string(rune('A'+i/26))+string(rune('A'+i%26))+`"`)
	}
	for name, doc := range map[string]string{
		"non-default host":   strings.Replace(good, `"registry.npmjs.org"`, `"mirror.example"`, 1),
		"MAL advisory":       strings.Replace(good, `"GHSA-1"`, `"MAL-2026-1"`, 1),
		"bad advisory id":    strings.Replace(good, `"GHSA-1"`, `"bad id"`, 1),
		"overlong advisory":  strings.Replace(good, `"GHSA-1"`, `"`+strings.Repeat("A", 129)+`"`, 1),
		"duplicate advisory": strings.Replace(good, `["GHSA-1"]`, `["GHSA-1","GHSA-1"]`, 1),
		"65 advisories":      strings.Replace(good, `["GHSA-1"]`, `[`+strings.Join(tooMany, ",")+`]`, 1),
		"socket cause":       strings.Replace(good, `"release_too_new"`, `"socket_low_score"`, 1),
		"duplicate cause":    strings.Replace(good, `["release_too_new"]`, `["release_too_new","release_too_new"]`, 1),
		"empty both":         strings.Replace(strings.Replace(good, `["GHSA-1"]`, `[]`, 1), `["release_too_new"]`, `[]`, 1),
	} {
		if _, err := ReadAcceptances([]byte(doc)); err == nil {
			t.Errorf("%s: expected error, got nil", name)
		}
	}
}

// G2 (ticket 1711): the core does not rely on its caller for the named roots. The Socket document is what names the command's
// artifacts (the release reading marks a root only while the cooldown is on): without it a followed closure confirmation clears
// nothing, whatever the release reading holds, and no closure record is written for an answer.
func TestFollowedClosureConfirmationClearsNothingWithoutTheSocketDocument(t *testing.T) {
	adv := Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}, Causes: []string{}}
	for _, tc := range []struct {
		label    string
		releases *Releases
		socket   *SocketEvidence
		want     string
	}{
		{"no Socket document, no release reading", nil, nil, "stopped"},
		{"no Socket document, an empty release reading (the cooldown off)", releasesOf(0, SecurityFixExempt), nil, "stopped"},
		{"no Socket document, a release reading that marks no root", releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 2400)), nil, "stopped"},
		{"a Socket document with no root, no release reading", nil, socketOf(), "clear"},
		{"a Socket document with no root, an empty release reading", releasesOf(0, SecurityFixExempt), socketOf(), "clear"},
		{"a Socket document that names the artifact", releasesOf(0, SecurityFixExempt), socketOf(sroot("dep", "1.0.0", SocketClear)), "stopped"},
	} {
		r := Decide(Input{
			Target:   graphOf(t, pkgs("dep", "1.0.0")),
			Evidence: evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(adv),
			Releases: tc.releases,
			Socket:   tc.socket,
		})
		if r.Outcome.Status != tc.want {
			t.Errorf("%s: outcome=%+v, want %s", tc.label, r.Outcome, tc.want)
		}
	}
	// the origin's side: an operator's answer for an unnamed dependency is a closure record with the Socket document, and none without
	ans := []Answered{{Name: "dep", Version: "1.0.0", Class: ClassAdverseAdvisory, Token: "WARN_TTY_OVERRIDE", Advisories: []string{"GHSA-1"}}}
	origin := func(socket *SocketEvidence) Report {
		ev := evidenceOf(read("dep", "1.0.0", hit("GHSA-1", SeverityHigh))).accepting(accept(AcceptLocalExact, "dep", "1.0.0"))
		ev.Answered = ans
		return Decide(Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: ev, Socket: socket,
			Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{}, Socket: []Identity{}, Answered: ans}})
	}
	if r := origin(socketOf()); r.Outcome.Status != "clear" || len(r.ConfirmedClosureRecords) != 1 {
		t.Fatalf("with a Socket document that names nothing: outcome=%+v records=%+v", r.Outcome, r.ConfirmedClosureRecords)
	}
	if r := origin(nil); r.Outcome.Status != "clear" || len(r.ConfirmedClosureRecords) != 0 || len(r.SkippedClosureRecords) != 0 {
		t.Fatalf("without the Socket document: outcome=%+v records=%+v skipped=%+v", r.Outcome, r.ConfirmedClosureRecords, r.SkippedClosureRecords)
	}
	if r := origin(socketOf(sroot("dep", "1.0.0", SocketClear))); len(r.ConfirmedClosureRecords) != 0 {
		t.Fatalf("a named root got a closure record: %+v", r.ConfirmedClosureRecords)
	}
}

// G3 (ticket 1711): with several followed origins, each advisory is cleared by any origin whose record lists it for that exact
// artifact; an advisory no origin lists is not. The documents promise nothing more.
func TestFollowedClosureConfirmationsOfTwoOriginsClearEachAdvisoryTheyListAndNothingElse(t *testing.T) {
	a := Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}, Causes: []string{}}
	b := Acceptance{Kind: AcceptFollowedClosure, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-2"}, Causes: []string{}}
	decide := func(hits ...AdvisoryHit) Report {
		return Decide(Input{
			Target:   graphOf(t, pkgs("dep", "1.0.0")),
			Evidence: evidenceOf(read("dep", "1.0.0", hits...)).accepting(a, b),
			Releases: releasesOf(0, SecurityFixExempt),
			Socket:   socketOf(),
		})
	}
	if r := decide(hit("GHSA-1", SeverityHigh), hit("GHSA-2", SeverityHigh)); r.Outcome.Status != "clear" {
		t.Fatalf("two origins listing one identifier each: outcome=%+v", r.Outcome)
	}
	r := decide(hit("GHSA-1", SeverityHigh), hit("GHSA-2", SeverityHigh), hit("GHSA-3", SeverityHigh))
	if r.Outcome.Status != "stopped" || r.Outcome.Class != ClassAdverseAdvisory || len(r.Outstanding) != 1 ||
		!reflect.DeepEqual(r.Outstanding[0].Items[0].Advisories, []string{"GHSA-3"}) {
		t.Fatalf("a third identifier no origin lists: outcome=%+v outstanding=%+v", r.Outcome, r.Outstanding)
	}
}

func TestClosureOverrideScope(t *testing.T) {
	override := Acceptance{Kind: AcceptFollowedClosureOverride, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}}
	if err := validateAcceptances([]Acceptance{override}); err != nil || !hasFollowedAcceptance([]string{override.Kind}) {
		t.Fatal("invalid or treated as local", err)
	}
	for _, tc := range []struct {
		name  string
		named bool
		hits  []AdvisoryHit
		clear bool
	}{
		{"unnamed", false, []AdvisoryHit{hit("GHSA-1", SeverityCritical)}, true},
		{"named", true, []AdvisoryHit{hit("GHSA-1", SeverityCritical)}, false},
		{"new advisory", false, []AdvisoryHit{hit("GHSA-1", SeverityCritical), hit("GHSA-2", SeverityCritical)}, false},
		{"unrelated high", false, []AdvisoryHit{hit("GHSA-2", SeverityHigh)}, false},
	} {
		in := Input{Target: graphOf(t, pkgs("dep", "1.0.0")), Evidence: evidenceOf(read("dep", "1.0.0", tc.hits...)).accepting(override), Socket: socketOf()}
		if tc.named {
			in.Socket = socketOf(sroot("dep", "1.0.0", SocketClear))
		}
		r := Decide(in)
		if (r.Outcome.Status == "clear") != tc.clear {
			t.Errorf("%s: %+v", tc.name, r.Outcome)
		}
	}
}

func TestClosureOverrideCombinedAnswers(t *testing.T) {
	for _, name := range []string{"dep", "other"} {
		graph := graphOf(t, pkgs("dep", "1.0.0", "other", "1.0.0"))
		critical := hit("GHSA-1", SeverityCritical)
		high := hit("GHSA-2", SeverityHigh)
		doc := evidenceOf(read("dep", "1.0.0", critical), read("other", "1.0.0", high))
		if name == "dep" {
			doc = evidenceOf(read("dep", "1.0.0", critical, high), read("other", "1.0.0"))
		}
		override := Acceptance{Kind: AcceptFollowedClosureOverride, Name: "dep", Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-1"}}
		answer := Acceptance{Kind: AcceptFollowedClosure, Name: name, Version: "1.0.0", Host: DefaultRegistryHost, Advisories: []string{"GHSA-2"}, Causes: []string{"release_too_new"}}
		in := Input{Target: graph, Evidence: doc.accepting(override), Socket: socketOf(), Releases: releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 10), reading("other", "1.0.0", 500))}
		if name == "other" {
			in.Releases = releasesOf(3, SecurityFixExempt, reading("dep", "1.0.0", 500), reading("other", "1.0.0", 10))
		}
		if r := Decide(in); r.Outcome.Status != "stopped" {
			t.Fatal("only a critical override", name, r.Outcome)
		}
		in.Evidence = doc.accepting(override, answer)
		if r := Decide(in); r.Outcome.Status != "clear" {
			t.Fatal("both answers", name, r.Outcome, r.Outstanding)
		}
	}
}
