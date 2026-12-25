package projectlane

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
)

func unattestedArtifact(why, version, source string, established bool) Artifact {
	a := Artifact{Name: "acme/shop", Version: version, Source: source, Hash: commit, Path: "vendor/acme/shop", Unattested: why, Established: established}
	if why == UnattestedBranch {
		a.Registry = "repo.packagist.org"
	}
	if why == UnattestedLocal {
		a.Kind = KindLocal
	}
	return a
}

const shopZip = "https://api.github.com/repos/acme/shop/zipball/0123456789abcdef0123456789abcdef01234567"

func TestWhatNoPublicRecordSpeaksFor(t *testing.T) {
	read := IdentityEvidence{Name: "acme/shop", Version: "dev-main", Coverage: CoverageComplete}
	advised, malware := read, read
	advised.Advisories = []AdvisoryHit{{ID: "GHSA-x", Severity: "critical"}}
	malware.Advisories = []AdvisoryHit{{ID: "MAL-1", Severity: "critical", Malware: true}}
	for _, tc := range []struct {
		what     string
		artifact Artifact
		resident bool
		evidence []IdentityEvidence
		cause    string
		class    string
		said     bool // the report calls it introduced
	}{
		{"a new branch", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, false), false, []IdentityEvidence{read}, GapUnattested, ClassMissingEvidence, true},
		{"the project's own branch, moved", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, true), false, []IdentityEvidence{read}, "", "", false},
		{"the same branch as before", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, false), true, []IdentityEvidence{read}, "", "", false},
		{"advisories say nothing of a branch", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, true), false, []IdentityEvidence{advised}, "", "", false},
		{"malware counts for a branch", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, true), true, []IdentityEvidence{malware}, "", ClassMalice, false},
		{"malware that could not be read", unattestedArtifact(UnattestedBranch, "dev-main", shopZip, true), true, nil, GapAdvisoryReading, ClassMissingEvidence, false},
		{"a new repository", unattestedArtifact(UnattestedSource, "1.0.0", shopZip, false), false, nil, GapUnattested, ClassMissingEvidence, true},
		{"the project's own repository", unattestedArtifact(UnattestedSource, "1.0.0", shopZip, true), false, nil, "", "", false},
		{"a new directory of the project", unattestedArtifact(UnattestedLocal, "dev-main", "packages/shop", false), false, nil, "", "", false},
	} {
		target := supplied(t, Hosts{}, tc.artifact)
		if len(target.Identities()) != 0 {
			t.Errorf("%s: a public service would be asked about %v", tc.what, target.Identities())
		}
		in := Input{Target: target, Evidence: Evidence{SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}}, Identities: tc.evidence}}
		if tc.resident {
			in.Baseline, in.HasBaseline = target, true
		}
		report := Decide(in)
		cause := ""
		if len(report.Coverage) > 0 {
			cause = report.Coverage[0].Cause
		}
		if cause != tc.cause || report.Outcome.Class != tc.class || !report.Bindability.Bound {
			t.Errorf("%s: gap %q, outcome %+v, bindability %+v", tc.what, cause, report.Outcome, report.Bindability)
		}
		if len(report.Unattested) != 1 || report.Unattested[0].Introduced != tc.said {
			t.Errorf("%s: %+v", tc.what, report.Unattested)
		}
	}
	if o := supplied(t, Hosts{}, unattestedArtifact(UnattestedSource, "1.0.0", shopZip, false)); len(o.Branches()) != 0 {
		t.Errorf("the name of another repository's package is sent out: %v", o.Branches())
	}
}

func TestAPrivateComposerOrigin(t *testing.T) {
	view := func(ns string) Hosts {
		return Hosts{Private: privtrust.Build(privtrust.Policy{Registries: map[string]privtrust.Registry{
			"ours": {Ecosystem: "composer", Origin: "https://github.com/acme", Namespace: []string{ns}}}}, privtrust.FollowState{}, nil)}
	}
	for what, tc := range map[string]struct {
		ns, source string
		malice     bool
		unattested int
	}{
		"from its origin":      {"acme/*", shopZip, false, 0},
		"from another account": {"acme/*", strings.Replace(shopZip, "/acme/", "/acme-evil/", 1), true, 0},
		"another namespace":    {"other/*", shopZip, false, 1},
	} {
		target := supplied(t, view(tc.ns), unattestedArtifact(UnattestedSource, "1.0.0", tc.source, false))
		report := Decide(Input{Target: target, Evidence: Evidence{SchemaVersion: EvidenceSchema}})
		if (report.Outcome.Class == ClassMalice) != tc.malice || len(report.Unattested) != tc.unattested {
			t.Errorf("%s: %+v, unattested %v", what, report.Outcome, report.Unattested)
		}
		if tc.ns == "acme/*" && !tc.malice && report.Outcome.Status != "clear" {
			t.Errorf("%s: %+v", what, report.Outcome)
		}
		if len(target.Identities()) != 0 {
			t.Errorf("%s: a public service would be asked", what)
		}
	}
}
