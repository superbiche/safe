package maintenance

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
)

// A lockfile records optional packages even when installation skipped them.
// The fixture deliberately keeps another package to produce a real manifest.
func optionalFixLock(version string, nested bool) map[string]any {
	lock := npmLock(version)
	packages := lock["packages"].(map[string]any)
	fix := packages["node_modules/fix"].(map[string]any)
	fix["optional"] = true
	root := packages[""].(map[string]any)
	delete(root["dependencies"].(map[string]string), "fix")
	root["optionalDependencies"] = map[string]string{"fix": version}
	if nested {
		packages["node_modules/resident/node_modules/fix"] = fix
		packages["node_modules/resident"].(map[string]any)["optionalDependencies"] = map[string]string{"fix": version}
	}
	return lock
}

func (e *example) optionalProject(dir, version string, nested bool, omit string) string {
	e.t.Helper()
	project := e.project(dir, version)
	e.write(dir+"/package-lock.json", optionalFixLock(version, nested))
	if nested {
		e.write(dir+"/node_modules/resident/node_modules/fix/package.json", map[string]string{"name": "fix", "version": version})
	}
	if omit != "" {
		if err := os.Rename(filepath.Join(project, omit), e.dir+"/not-installed"); err != nil {
			e.t.Fatal(err)
		}
	}
	return project
}

func TestOptionalTargetMustBeMeasuredAtItsLocation(t *testing.T) {
	for _, tc := range []struct {
		name, baselineMissing, serviceMissing string
		nested, inPlace                       bool
	}{
		{name: "present"},
		{name: "nested present", nested: true},
		{name: "absent from baseline", baselineMissing: "node_modules/fix"},
		{name: "baseline has a different copy", nested: true, baselineMissing: "node_modules/resident/node_modules/fix"},
		{name: "missing fix", serviceMissing: "node_modules/fix"},
		{name: "service has a different copy", nested: true, serviceMissing: "node_modules/fix"},
		{name: "overwritten baseline", nested: true, inPlace: true, serviceMissing: "node_modules/resident/node_modules/fix"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setup(t)
			e.args["project"] = e.optionalProject("installed", "1.0.0", tc.nested, tc.baselineMissing)
			e.args["baseline"] = e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
			e.args["head"] = e.write("candidate.lock", optionalFixLock("1.1.0", tc.nested))
			selected := e.selectCandidates()
			if tc.baselineMissing != "" {
				if len(selected.Candidates) != 0 || !slices.Contains(selected.Reasons, "unmeasured_target_occurrence") {
					t.Fatal("selected an unmeasured optional occurrence", selected)
				}
				e.args["deployment"] = "in-place"
				d := e.expect(relais.StatusIncomplete)
				if d.RetainedAt != "" || d.State != relais.StateOpen || slices.Contains(d.Reasons, "no_changes") {
					t.Fatal("retained or misreported a missing baseline", d)
				}
				return
			}
			if len(selected.Candidates) != 1 || selected.Candidates[0].Status != relais.NeedsDelta {
				t.Fatal(selected)
			}
			dir := "deployed"
			if tc.inPlace {
				e.args["deployment"] = "in-place"
				dir = "installed"
			}
			before := e.expect(relais.StatusReady)
			e.now = e.now.Add(time.Minute)
			e.args["service"] = e.optionalProject(dir, "1.1.0", tc.nested, tc.serviceMissing)
			// Even a fresh, matching smoke result cannot stand in for the missing bytes.
			inv, err := e.runner.inventory(e.args["service"], "npm")
			if err != nil {
				t.Fatal(err)
			}
			e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: e.now.Format(time.RFC3339), Inventory: inv, Predeployment: before.Predeployment})
			if tc.serviceMissing == "" {
				e.expect(relais.StatusEffective)
				return
			}
			d := e.expect(relais.StatusIncomplete)
			if d.State != relais.StateOpen || !slices.Contains(d.Reasons, "service_inventory_mismatch") || slices.Contains(d.Reasons, "no_changes") || d.Mitigation.Status != relais.MitigationRecommended {
				t.Fatal("unobserved fix was reported as verified", d)
			}
		})
	}
}

func TestAffectedRequiredCopyWithAnUnchangedUninstalledSibling(t *testing.T) {
	testRequiredCopyWithOmittedSibling(t, false)
}

func TestAffectedRequiredCopyWhenAnOmittedSiblingAlsoUpdates(t *testing.T) {
	testRequiredCopyWithOmittedSibling(t, true)
}

func testRequiredCopyWithOmittedSibling(t *testing.T, updateSibling bool) {
	t.Helper()
	e := setup(t)
	candidate := func(version string) map[string]any {
		lock := lockWithOptionalResident(version)
		pkgs := lock["packages"].(map[string]any)
		pkgs["node_modules/resident"].(map[string]any)["dependencies"] = map[string]string{"fix": "^1.0.0"}
		nested := "1.0.0"
		if updateSibling {
			nested = version
		}
		pkgs["node_modules/resident/node_modules/fix"] = map[string]any{"version": nested, "optional": true, "resolved": archive("fix", nested), "integrity": sri(nested)}
		return lock
	}
	install := func(dir, version string) any {
		lock := candidate(version)
		e.write(dir+"/package-lock.json", lock)
		e.write(dir+"/node_modules/fix/package.json", map[string]string{"name": "fix", "version": version})
		e.write(dir+"/node_modules/fix/index.js", "// installed bytes")
		return e.run("relais inventory", "--project", e.dir+"/"+dir, "--ecosystem", "npm")
	}
	e.args["project"] = e.dir + "/old"
	e.args["baseline"] = e.write("deployment.json", install("old", "1.0.0"))
	e.args["head"] = e.write("candidate.lock", candidate("1.1.0"))
	if got := e.selectCandidates(); len(got.Candidates) != 1 || got.Candidates[0].Status != relais.NeedsDelta {
		t.Fatal(got)
	}
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	if got := before; len(got.Changes) != 1 || got.Changes[0].Path != "node_modules/fix" || got.Predeployment == nil {
		t.Fatal(got)
	}
	e.args["service"] = e.args["project"]
	e.now = e.now.Add(time.Minute)
	smokeResult := func(inv any) {
		e.args["smoke"] = e.write("smoke.json", map[string]any{"schema_version": 1, "outcome": "passed", "verified_at": e.now.Format(time.RFC3339), "inventory": inv, "predeployment": before.Predeployment})
	}
	smokeResult(install("old", "1.1.0"))
	e.expect(relais.StatusEffective)
	// If that subtree actually appears, its entries rejoin the comparison.
	nested := "1.0.0"
	if updateSibling {
		nested = "1.1.0"
	}
	e.write("old/node_modules/resident/package.json", map[string]string{"name": "resident", "version": "1.0.0"})
	e.write("old/node_modules/resident/node_modules/fix/package.json", map[string]string{"name": "fix", "version": nested})
	smokeResult(e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	if got := e.expect(relais.StatusBlocked); len(got.Changes) != 3 || got.State != relais.StateOpen {
		t.Fatal(got)
	}
}

func TestMissingSiblingNeedsBothParentMeasurements(t *testing.T) {
	const parent = "node_modules/@scope/parent"
	const child = parent + "/node_modules/@scope/child"
	for _, tc := range []struct {
		label      string
		base, head map[string]bool
		want       bool
	}{
		{"observed", nil, nil, true},
		{"both absent", map[string]bool{parent: true, child: true}, map[string]bool{parent: true, child: true}, true},
		{"no previous sibling", map[string]bool{parent: true}, map[string]bool{parent: true, child: true}, false},
		{"parent newly absent", map[string]bool{child: true}, map[string]bool{parent: true, child: true}, false},
		{"parent now installed", map[string]bool{parent: true, child: true}, map[string]bool{child: true}, false},
	} {
		if verifiedSiblings([]string{child}, cidelta.Deployment{AbsentBase: tc.base, AbsentHead: tc.head}) != tc.want {
			t.Error(tc.label)
		}
	}
	absent := map[string]bool{parent: true}
	if verifiedSiblings([]string{parent}, cidelta.Deployment{AbsentBase: absent, AbsentHead: absent}) {
		t.Error("allowed a missing top-level target")
	}
}
