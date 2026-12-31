package cidelta

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const deployTime = "2026-01-08T12:00:00Z"

func npmEntry(path, version, flags string) string {
	name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
	return fmt.Sprintf(`%q:{"version":%q,"resolved":"https://registry.npmjs.org/%s/-/%s-%s.tgz","integrity":"sha512-%s%s"%s}`,
		path, version, name, name, version, name, version, flags)
}

func npmLock(entries ...string) []byte {
	return []byte(`{"lockfileVersion":3,"packages":{` + strings.Join(append([]string{`"":{"name":"app"}`}, entries...), ",") + `}}`)
}

func composerEntry(version string) string {
	return fmt.Sprintf(`{"name":"example/helper","version":%q,"type":"library","dist":{"type":"zip","url":"https://api.github.com/repos/example/helper/zipball/abc","reference":"abc","shasum":""}}`, version)
}

func composerLock(prod, dev string) []byte {
	return []byte(`{"packages":[` + prod + `],"packages-dev":[` + dev + `]}`)
}

func affectedReading(eco, name, version string) IdentityReading {
	r := clearReading(eco, name, version, "2026-01-01T00:00:00Z")
	r.Signals.OSV.Advisories = []AdvisoryHit{{ID: "GHSA-crit", Severity: "critical"}}
	return r
}

func deployOptions(eco string, base, head []byte, ids ...IdentityReading) Options {
	ev := makeEvidence(eco, base, head, deployTime, "snap", "snap", ids)
	return Options{BaseBytes: base, HeadBytes: head, BaseProvided: true, HeadProvided: true,
		EvaluatedAt: deployTime, Evidence: &ev, EvidenceProvided: true}
}

func mustDeploy(t *testing.T, opts Options, measured map[Archive]string, d Deployment) Report {
	t.Helper()
	rep, err := ObserveDeployment(opts, measured, d)
	if err != nil {
		t.Fatal(err)
	}
	if rep.BaseSHA256 != sha256Hex(opts.BaseBytes) || rep.HeadSHA256 != sha256Hex(opts.HeadBytes) {
		t.Fatal("report does not carry the exact raw lock hashes")
	}
	return rep
}

func requireIntroduced(t *testing.T, rep Report, path string) {
	t.Helper()
	if rep.Status != StatusObserved || rep.Finding != FindingAdverse || len(rep.Introduced) != 1 {
		t.Fatalf("unexpected report: %+v", rep)
	}
	row := rep.Introduced[0]
	if row.Path != path || row.ChangeReason != ChangeAdded || row.Previous != nil || !reflect.DeepEqual(row.IntroducedAdvisories, []string{"GHSA-crit"}) {
		t.Fatalf("unexpected row: %+v", row)
	}
}

func requireNoDelta(t *testing.T, rep Report) {
	t.Helper()
	if rep.Status != StatusObserved || rep.Finding != FindingClear || len(rep.Introduced)+len(rep.Removed) != 0 {
		t.Fatalf("unexpected report: %+v", rep)
	}
}

func TestDeploymentIncludes(t *testing.T) {
	d := Deployment{Production: true, AbsentBase: map[string]bool{"b": true, "x": false}, AbsentHead: map[string]bool{"h": true}}
	for _, c := range []struct {
		a          Archive
		base, head bool
	}{
		{Archive{Path: "b"}, false, true},
		{Archive{Path: "h"}, true, false},
		{Archive{Path: "x"}, true, true},
		{Archive{Path: "b/nested"}, true, true},
		{Archive{Path: "x", Dev: true}, false, false},
	} {
		if d.Includes(c.a, false) != c.base || d.Includes(c.a, true) != c.head {
			t.Errorf("wrong membership for %+v", c.a)
		}
	}
	if !(Deployment{}).Includes(Archive{Path: "x", Dev: true}, true) {
		t.Error("a full deployment includes development packages")
	}
}

func TestDeploymentOptionalPresence(t *testing.T) {
	const path = "node_modules/opt"
	base, head := npmLock(npmEntry(path, "1.0.0", `,"optional":true`)), npmLock(npmEntry(path, "1.0.0", ""))
	opts := deployOptions(EcosystemNPM, base, head, affectedReading(EcosystemNPM, "opt", "1.0.0"))
	absent := map[string]bool{path: true}

	full, err := Observe(opts)
	if err != nil {
		t.Fatal(err)
	}
	requireNoDelta(t, full)
	requireIntroduced(t, mustDeploy(t, opts, nil, Deployment{AbsentBase: absent}), path)
	requireNoDelta(t, mustDeploy(t, opts, nil, Deployment{AbsentBase: absent, AbsentHead: absent}))
	requireNoDelta(t, mustDeploy(t, opts, nil, Deployment{}))

	gone := mustDeploy(t, opts, nil, Deployment{AbsentHead: absent})
	if len(gone.Introduced) != 0 || len(gone.Removed) != 1 || gone.Removed[0].Path != path {
		t.Fatalf("unexpected removal: %+v", gone)
	}
}

func TestDeploymentDevPromotion(t *testing.T) {
	const path, copyPath = "node_modules/tool", "node_modules/app/node_modules/tool"
	reading := affectedReading(EcosystemNPM, "tool", "1.0.0")
	base, head := npmLock(npmEntry(path, "1.0.0", `,"dev":true`)), npmLock(npmEntry(path, "1.0.0", ""))
	opts := deployOptions(EcosystemNPM, base, head, reading)
	requireIntroduced(t, mustDeploy(t, opts, nil, Deployment{Production: true}), path)
	requireNoDelta(t, mustDeploy(t, opts, nil, Deployment{}))

	installed := deployOptions(EcosystemNPM, head, head, reading)
	requireNoDelta(t, mustDeploy(t, installed, nil, Deployment{Production: true}))

	// Another copy of the identity was installed: its advisory remains. If
	// that copy was itself absent, the advisory is introduced.
	base = npmLock(npmEntry(path, "1.0.0", `,"dev":true`), npmEntry(copyPath, "1.0.0", ""))
	head = npmLock(npmEntry(path, "1.0.0", ""), npmEntry(copyPath, "1.0.0", ""))
	opts = deployOptions(EcosystemNPM, base, head, reading)
	rep := mustDeploy(t, opts, nil, Deployment{Production: true})
	if len(rep.Introduced) != 1 || len(rep.Introduced[0].IntroducedAdvisories) != 0 || !reflect.DeepEqual(rep.Introduced[0].RemainingAdvisories, []string{"GHSA-crit"}) {
		t.Fatalf("unexpected copy: %+v", rep)
	}
	absent := map[string]bool{copyPath: true}
	requireIntroduced(t, mustDeploy(t, opts, nil, Deployment{Production: true, AbsentBase: absent, AbsentHead: absent}), path)
}

func TestDeploymentComposerSections(t *testing.T) {
	entry := composerEntry("1.0.0")
	dev, prod := composerLock("", entry), composerLock(entry, "")
	measured := map[Archive]string{}
	for _, raw := range [][]byte{dev, prod} {
		archives, err := Archives(raw, EcosystemComposer)
		if err != nil {
			t.Fatal(err)
		}
		if len(archives) != 1 || archives[0].Dev != strings.HasPrefix(archives[0].Path, "packages-dev/") {
			t.Fatalf("wrong development flag: %+v", archives)
		}
		measured[archives[0]] = strings.Repeat("a", 64)
	}
	reading := affectedReading(EcosystemComposer, "example/helper", "1.0.0")
	promote := deployOptions(EcosystemComposer, dev, prod, reading)

	requireIntroduced(t, mustDeploy(t, promote, measured, Deployment{Production: true}), "packages/example/helper")
	moved := mustDeploy(t, promote, measured, Deployment{})
	if len(moved.Introduced) != 1 || moved.Introduced[0].ChangeReason != ChangeSection || !reflect.DeepEqual(moved.Introduced[0].RemainingAdvisories, []string{"GHSA-crit"}) {
		t.Fatalf("unexpected move: %+v", moved)
	}
	demoted := mustDeploy(t, deployOptions(EcosystemComposer, prod, dev, reading), measured, Deployment{Production: true})
	if len(demoted.Introduced) != 0 || len(demoted.Removed) != 1 {
		t.Fatalf("unexpected demotion: %+v", demoted)
	}

	// The digest of an omitted development archive is still required.
	resident := deployOptions(EcosystemComposer, dev, dev, reading)
	requireNoDelta(t, mustDeploy(t, resident, measured, Deployment{Production: true}))
	for key := range measured {
		if key.Dev {
			measured[key] = "invalid"
		}
	}
	rep := mustDeploy(t, resident, measured, Deployment{Production: true})
	if rep.Status != StatusUnmeasured || !containsString(rep.Reasons, "missing_integrity") {
		t.Fatalf("missing omitted digest passed: %+v", rep)
	}
}

func TestDeploymentFullMatchesObserver(t *testing.T) {
	for _, dir := range []string{"npm-v2-pmt", "npm-v3", "composer"} {
		ext, evidence := ".json", "evidence.json"
		if dir == "composer" {
			ext, evidence = ".lock", "evidence-complete.json"
		}
		ev, err := ParseEvidence(loadFixture(t, dir+"/"+evidence))
		if err != nil {
			t.Fatal(err)
		}
		opts := Options{BaseBytes: loadFixture(t, dir+"/before"+ext), HeadBytes: loadFixture(t, dir+"/after"+ext),
			BaseProvided: true, HeadProvided: true, EvaluatedAt: deployTime, Evidence: &ev, EvidenceProvided: true}
		want, err := Observe(opts)
		if err != nil {
			t.Fatal(err)
		}
		if got := mustDeploy(t, opts, nil, Deployment{}); mustJSON(t, got) != mustJSON(t, want) {
			t.Errorf("%s: full deployment differs from the observer", dir)
		}
	}
}

func TestDeploymentChecksOmittedArtifacts(t *testing.T) {
	const path = "node_modules/opt"
	entry := npmEntry(path, "1.0.0", `,"optional":true`)
	lock := npmLock(entry)
	reading := clearReading(EcosystemNPM, "opt", "1.0.0", "2026-01-01T00:00:00Z")
	absent := map[string]bool{path: true}
	d := Deployment{AbsentBase: absent, AbsentHead: absent}

	var fields map[string]any
	if err := json.Unmarshal([]byte("{"+entry+"}"), &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields[path].(map[string]any), "integrity")
	unsigned := strings.Trim(mustJSON(t, fields), "{}") + "}"
	for name, c := range map[string]struct {
		lock   []byte
		edit   func(*Evidence)
		reason string
	}{
		"missing reading":   {lock, func(e *Evidence) { e.Identities = nil }, "omitted_identity_missing_from_evidence"},
		"foreign reading":   {lock, func(e *Evidence) { e.Identities[0].Version = "9.9.9" }, "evidence_foreign_identity"},
		"tampered hash":     {lock, func(e *Evidence) { e.HeadSHA256 = strings.Repeat("0", 64) }, "evidence_head_sha256_mismatch"},
		"missing integrity": {npmLock(unsigned), nil, "missing_integrity"},
		"bundled":           {npmLock(npmEntry(path, "1.0.0", `,"inBundle":true`)), nil, "unsupported_bundled_entry"},
		"shrinkwrap":        {npmLock(npmEntry(path, "1.0.0", `,"hasShrinkwrap":true`)), nil, "unsupported_shrinkwrap_entry"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := deployOptions(EcosystemNPM, c.lock, c.lock, reading)
			if c.edit != nil {
				c.edit(opts.Evidence)
			}
			rep := mustDeploy(t, opts, nil, d)
			if rep.Status != StatusUnmeasured || !containsString(rep.Reasons, c.reason) {
				t.Fatalf("got %s %v, want %s", rep.Status, rep.Reasons, c.reason)
			}
		})
	}
	requireNoDelta(t, mustDeploy(t, deployOptions(EcosystemNPM, lock, lock, reading), nil, d))

	// Whitespace does not change the inventory, but it changes the raw hash.
	opts := deployOptions(EcosystemNPM, lock, lock, reading)
	opts.HeadBytes = append(append([]byte{}, lock...), '\n')
	if rep := mustDeploy(t, opts, nil, d); !containsString(rep.Reasons, "evidence_head_sha256_mismatch") {
		t.Fatalf("raw hash was not bound: %v", rep.Reasons)
	}
}

func TestDeploymentRefusesUnmeasurableAbsence(t *testing.T) {
	npm := npmLock(npmEntry("node_modules/opt", "1.0.0", ""))
	composer := composerLock(composerEntry("1.0.0"), "")
	for name, c := range map[string]struct {
		eco, path string
		lock      []byte
	}{
		"unknown npm path": {EcosystemNPM, "node_modules/other", npm},
		"composer":         {EcosystemComposer, "packages/example/helper", composer},
	} {
		for _, d := range []Deployment{{AbsentBase: map[string]bool{c.path: true}}, {AbsentHead: map[string]bool{c.path: true}}} {
			if _, err := ObserveDeployment(deployOptions(c.eco, c.lock, c.lock), nil, d); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	}
}

func TestDeploymentKeepsSameVersionOriginAndIntegrityChanges(t *testing.T) {
	const path = "node_modules/opt"
	base := npmEntry(path, "1.0.0", `,"optional":true`)
	source := strings.Replace(base, "registry.npmjs.org", "other.example", 1)
	integrity := strings.Replace(base, "sha512-opt", "sha512-other", 1)
	for reason, next := range map[string]string{
		"same_version_source_changed":               source,
		"same_version_integrity_changed":            integrity,
		"same_version_source_and_integrity_changed": strings.Replace(source, "sha512-opt", "sha512-other", 1),
	} {
		for _, side := range []string{"before", "after", "both"} {
			t.Run(reason+"/"+side, func(t *testing.T) {
				d := Deployment{AbsentBase: map[string]bool{path: side != "after"}, AbsentHead: map[string]bool{path: side != "before"}}
				opts := deployOptions(EcosystemNPM, npmLock(base), npmLock(next), clearReading(EcosystemNPM, "opt", "1.0.0", "2026-01-01T00:00:00Z"))
				report := mustDeploy(t, opts, nil, d)
				if report.Finding != FindingAdverse || !containsString(report.Reasons, reason) {
					t.Fatalf("missed change across omitted paths: %s %v", report.Finding, report.Reasons)
				}
				opts.Evidence.Identities = nil
				report = mustDeploy(t, opts, nil, d)
				if report.Finding != FindingAdverse || report.Status != StatusUnmeasured || !containsString(report.Reasons, reason) {
					t.Fatal("a second evidence gap masked the origin change", report.Reasons)
				}
			})
		}
	}
}
