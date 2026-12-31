package maintenance

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
)

func lockWithOptionalResident(version string) map[string]any {
	base := npmLock(version)
	pkgs := base["packages"].(map[string]any)
	root := pkgs[""].(map[string]any)
	delete(root["dependencies"].(map[string]string), "resident")
	root["optionalDependencies"] = map[string]string{"resident": "1.0.0"}
	pkgs["node_modules/resident"].(map[string]any)["optional"] = true
	return base
}

func withAbsentOptional(t *testing.T) *example {
	t.Helper()
	e := setup(t)
	e.write("installed/package-lock.json", lockWithOptionalResident("1.0.0"))
	if err := os.Rename(e.args["project"]+"/node_modules/resident", e.dir+"/omitted"); err != nil {
		t.Fatal(err)
	}
	e.args["baseline"] = e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	return e
}

// A lock can keep the exact version while a new required edge brings the
// package onto the host for the first time.
func TestPreviouslyAbsentPackageIsAnIntroduction(t *testing.T) {
	e := withAbsentOptional(t)
	d := e.plan()
	if d.Status != relais.StatusBlocked || len(d.Changes) != 2 {
		t.Fatalf("an absent critical package becomes required at the same version, status=%s, changes=%d, reasons=%v", d.Status, len(d.Changes), d.Reasons)
	}
	for _, row := range d.Changes {
		if row.Name == "resident" && row.Path == "node_modules/resident" && row.Previous == nil && slices.Contains(row.IntroducedAdvisories, "CVE-2026-0001") {
			return
		}
	}
	t.Fatalf("no introduced critical on the new occurrence: %+v", d.Changes)
}

func TestInPlaceRetainsTheAbsenceRatherThanTheLockedVersion(t *testing.T) {
	e := withAbsentOptional(t)
	e.residentSignals([]cidelta.AdvisoryHit{})
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	if before.Predeployment == nil || !before.Predeployment.Absent["node_modules/resident"] || len(before.Changes) != 2 {
		t.Fatalf("unrecorded omission: %+v", before)
	}
	e.deployInPlace(before)
	after := e.expect(relais.StatusEffective)
	if len(after.Changes) != 2 || after.Baseline != "retained" {
		t.Fatalf("wrong retained delta %+v", after)
	}
	before.Predeployment.Absent = nil
	e.deployInPlace(before)
	e.expect(relais.StatusIncomplete)
}

func TestInPlaceProjectsUnchangedOptionalAbsenceUntilServiceMeasurement(t *testing.T) {
	e := withAbsentOptional(t)
	head := lockWithOptionalResident("1.1.0")
	e.args["head"] = e.write("candidate.lock", head)
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	if len(before.Changes) != 1 || before.Changes[0].Name != "fix" || before.Predeployment == nil || !before.Predeployment.Absent["node_modules/resident"] {
		t.Fatalf("wrong scope of rollout %+v", before)
	}
	e.args["service"] = e.args["project"]
	e.write("installed/package-lock.json", head)
	e.write("installed/node_modules/fix/package.json", map[string]string{"name": "fix", "version": "1.1.0"})
	verify := func(want string) decision {
		t.Helper()
		e.now = e.now.Add(time.Minute)
		current, err := e.runner.inventory(e.args["service"], "npm")
		if err != nil {
			t.Fatal(err)
		}
		e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: e.now.Format(time.RFC3339), Inventory: current, Predeployment: before.Predeployment})
		return e.expect(want)
	}
	if got := verify(relais.StatusEffective); len(got.Changes) != 1 || got.State != relais.StateClosed {
		t.Fatalf("unrelated omission prevented verification: %+v", got)
	}
	if err := os.Rename(e.dir+"/omitted", e.args["project"]+"/node_modules/resident"); err != nil {
		t.Fatal(err)
	}
	if got := verify(relais.StatusBlocked); len(got.Changes) != 2 || got.State != relais.StateOpen {
		t.Fatalf("missed actual introduction: %+v", got)
	}
}

func TestNoCandidateCannotIntroduceAnAbsentPackage(t *testing.T) {
	e := withAbsentOptional(t)
	delete(e.args, "head")
	delete(e.policy, "to")
	got := e.expect(relais.StatusUnavailable)
	if len(got.Changes) != 0 || !slices.Contains(got.Reasons, "no_fix_candidate") {
		t.Fatal(got)
	}
}

func TestOptionalProjectionChecksNewEdgesAndPackageMetadata(t *testing.T) {
	for name, edit := range map[string]func(map[string]any){
		"required by an update despite optional flag": func(pkgs map[string]any) {
			pkgs["node_modules/fix"].(map[string]any)["dependencies"] = map[string]string{"resident": "1.0.0"}
		},
		"changed platform selection": func(pkgs map[string]any) {
			pkgs["node_modules/resident"].(map[string]any)["os"] = []string{"linux"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := withAbsentOptional(t)
			head := lockWithOptionalResident("1.1.0")
			edit(head["packages"].(map[string]any))
			e.args["head"] = e.write("candidate.lock", head)
			got := e.expect(relais.StatusBlocked)
			if len(got.Changes) != 2 {
				t.Fatal(got)
			}
		})
	}
}
