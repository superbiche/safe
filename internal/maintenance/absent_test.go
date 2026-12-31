package maintenance

import (
	"os"
	"slices"
	"testing"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
)

func withAbsentOptional(t *testing.T) *example {
	t.Helper()
	e := setup(t)
	base := npmLock("1.0.0")
	pkgs := base["packages"].(map[string]any)
	root := pkgs[""].(map[string]any)
	delete(root["dependencies"].(map[string]string), "resident")
	root["optionalDependencies"] = map[string]string{"resident": "1.0.0"}
	pkgs["node_modules/resident"].(map[string]any)["optional"] = true
	e.write("installed/package-lock.json", base)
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
