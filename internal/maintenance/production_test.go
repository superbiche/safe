package maintenance

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
)

func (e *example) residentSignals(advisories []cidelta.AdvisoryHit) {
	e.t.Helper()
	normal := e.runner.Origin.Signals
	e.runner.Origin.Signals = func(ctx context.Context, eco string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
		readings, err := normal(ctx, eco, items)
		for i, item := range items {
			if item.Name == "resident" {
				readings[i].OSV.Advisories = advisories
			}
		}
		return readings, err
	}
	e.collect()
}

func developmentOnly(version, name string) map[string]any {
	lock := npmLock(version)
	packages := lock["packages"].(map[string]any)
	root := packages[""].(map[string]any)
	deps := root["dependencies"].(map[string]string)
	root["devDependencies"] = map[string]string{name: deps[name]}
	delete(deps, name)
	packages["node_modules/"+name].(map[string]any)["dev"] = true
	return lock
}

func (e *example) deployed(dir, version string) reuse.Resident {
	e.t.Helper()
	project := e.project(dir, version)
	lock := developmentOnly(version, "resident")
	e.write(dir+"/package-lock.json", lock)
	if err := os.Rename(project+"/node_modules/resident", e.dir+"/omitted-"+dir); err != nil {
		e.t.Fatal(err)
	}
	packages := lock["packages"].(map[string]any)
	e.write(dir+"/node_modules/.package-lock.json", map[string]any{"name": "project", "lockfileVersion": 3, "packages": map[string]any{"node_modules/fix": packages["node_modules/fix"]}})
	return e.run("relais inventory", "--project", project, "--ecosystem", "npm", "--profile", "production").(reuse.Resident)
}

func productionExample(t *testing.T) *example {
	t.Helper()
	e := setup(t)
	installed := e.deployed("installed", "1.0.0")
	if installed.Profile != "production" || installed.Packages != 1 {
		t.Fatalf("wrong observation %+v", installed)
	}
	e.args["baseline"] = e.write("deployment.json", installed)
	e.args["head"] = e.write("candidate.lock", developmentOnly("1.1.0", "resident"))
	return e
}

func TestProductionProfileComesOnlyFromTheDeployment(t *testing.T) {
	e := productionExample(t)
	for _, cmd := range []string{"relais inventory", "relais plan", "relais select", "relais watch"} {
		args := []string{"--project", e.args["project"]}
		switch cmd {
		case "relais inventory", "relais watch":
			args = append(args, "--ecosystem", "npm")
		default:
			args = append(args, "--policy", e.write("policy.json", e.policy), "--baseline", e.args["baseline"])
		}
		if cmd == "relais inventory" {
			if _, err := e.runner.execute(t.Context(), cmd, args); err == nil {
				t.Fatal("inferred production from missing packages")
			}
			args = append(args, "--profile", "typo")
		} else {
			args = append(args, "--profile", "production")
		}
		if _, err := e.runner.execute(t.Context(), cmd, args); err == nil {
			t.Error(cmd, "accepted profile override")
		}
	}
	delete(e.args, "baseline")
	e.expect(relais.StatusIncomplete)
}

func TestProductionTargetAndServiceEvidence(t *testing.T) {
	e := productionExample(t)
	selectFix := e.selectCandidates()
	if len(selectFix.Candidates) != 1 || selectFix.Candidates[0].Status != relais.NeedsDelta {
		t.Fatalf("selection: %+v", selectFix)
	}
	before := e.expect(relais.StatusReady)
	if before.State != relais.StateOpen || len(before.Changes) != 1 || before.Changes[0].Name != "fix" || before.Resident.Profile != "production" {
		t.Fatal(before)
	}
	current := e.deployed("new", "1.1.0")
	e.args["service"] = e.dir + "/new"
	verify := func(inv reuse.Resident, status string) {
		t.Helper()
		e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: e.now.Format(time.RFC3339), Inventory: inv})
		got := e.expect(status)
		if (got.State == relais.StateClosed) != (status == relais.StatusEffective) {
			t.Fatal(got)
		}
	}
	verify(current, relais.StatusEffective)
	current.Profile = ""
	verify(current, relais.StatusIncomplete)
	e.policy["name"] = "resident"
	delete(e.policy, "to")
	if s := e.selectCandidates(); len(s.Candidates) != 0 || !slices.Contains(s.Reasons, "target_not_installed") {
		t.Fatal(s)
	}
}

func TestProductionOmissionsAffectExposureAndNeverAuthorizeALock(t *testing.T) {
	for name, test := range map[string]func(*example){
		"critical promoted to production at same version": func(e *example) {
			e.write("candidate.lock", npmLock("1.1.0"))
			got := e.expect(relais.StatusBlocked)
			if len(got.Changes) != 2 {
				t.Fatal(got)
			}
		},
		"target becomes dev-only": func(e *example) {
			head := developmentOnly("1.1.0", "fix")
			entries := head["packages"].(map[string]any)
			entries["node_modules/resident"].(map[string]any)["dev"] = true
			root := entries[""].(map[string]any)
			delete(root["dependencies"].(map[string]string), "resident")
			root["devDependencies"].(map[string]string)["resident"] = "1.0.0"
			e.write("candidate.lock", head)
			d := e.expect(relais.StatusIncomplete)
			if !slices.Contains(d.Coverage, "target_not_in_deployment") {
				t.Fatal(d)
			}
		},
		"omitted local block": func(e *example) {
			e.runner.Blocked = func(eco, name string) (bool, error) { return name == "resident", nil }
			e.expect(relais.StatusBlocked)
		},
		"omitted malware": func(e *example) {
			e.residentSignals([]cidelta.AdvisoryHit{{ID: "MAL-2026-0099", Severity: "critical", Malware: true, Aliases: []string{}}})
			e.expect(relais.StatusBlocked)
		},
		"omitted integrity change": func(e *example) {
			head := developmentOnly("1.1.0", "resident")
			head["packages"].(map[string]any)["node_modules/resident"].(map[string]any)["integrity"] = sri("3.4.0")
			e.write("candidate.lock", head)
			e.expect(relais.StatusIncomplete)
		},
	} {
		t.Run(name, func(t *testing.T) { test(productionExample(t)) })
	}
}
