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

func TestPlanChecksRequiredProductionGraphBeforeOmittingDevelopment(t *testing.T) {
	e := productionExample(t)
	head := developmentOnly("1.1.0", "resident")
	pkgs := head["packages"].(map[string]any)
	pkgs[""].(map[string]any)["dependencies"].(map[string]string)["tool"] = "1.1.0"
	tool := map[string]any{"version": "1.1.0", "resolved": archive("tool", "1.1.0"), "integrity": sri("1.1.0"), "dev": true}
	pkgs["node_modules/tool"] = tool
	e.args["head"] = e.write("candidate.lock", head)
	if got := e.expect(relais.StatusIncomplete); !slices.Contains(got.Reasons, "inconsistent_production_graph") {
		t.Fatal(got)
	}
	previous := e.runner.Blocked
	e.runner.Blocked = func(_, name string) (bool, error) { return name == "tool", nil }
	e.expect(relais.StatusBlocked)
	e.runner.Blocked = previous
	delete(tool, "dev")
	e.write("candidate.lock", head)
	if got := e.expect(relais.StatusWaiting); len(got.Changes) != 2 {
		t.Fatal(got)
	}
}

func TestOmittedDevelopmentTargetDoesNotRecommendMitigation(t *testing.T) {
	e := productionExample(t)
	e.policy["name"] = "resident"
	delete(e.policy, "to")
	delete(e.args, "head")
	for _, id := range []string{"CVE-2026-0001", "CVE-2026-1234"} {
		e.policy["advisory"] = id
		got := e.expect(relais.StatusIncomplete)
		if got.State != relais.StateOpen || !slices.Contains(got.Reasons, "target_not_installed") {
			t.Fatal(got)
		}
		if id == "CVE-2026-0001" {
			if got.Mitigation.Status != relais.MitigationNotApplicable {
				t.Fatal(got.Mitigation)
			}
		} else if got.Mitigation.Status != relais.MitigationRecommended || !slices.Contains(got.Mitigation.Reasons, "verify_other_exposure") {
			t.Fatal(got.Mitigation)
		}
		if selected := e.selectCandidates(); selected.Mitigation != got.Mitigation.Status || len(selected.Candidates) != 0 {
			t.Fatal("selection and planning disagree on an omitted target", selected, got.Mitigation)
		}
	}
}

func TestProductionLegacyPeersIsExplicitAndBoundToTheService(t *testing.T) {
	e := productionExample(t)
	candidate := func(version string) map[string]any {
		lock := developmentOnly(version, "resident")
		lock["packages"].(map[string]any)["node_modules/fix"].(map[string]any)["peerDependencies"] = map[string]string{"resident": "^1"}
		return lock
	}
	observe := func(dir, version string) reuse.Resident {
		t.Helper()
		e.write(dir+"/package-lock.json", candidate(version))
		project := e.dir + "/" + dir
		if _, err := e.runner.inventoryForProfile(project, "npm", "production"); err == nil {
			t.Fatal("ignored required peer in a standard production deployment")
		}
		if _, err := e.runner.inventoryForProfile(project, "composer", "production-legacy-peers"); err == nil {
			t.Fatal("npm profile accepted for Composer")
		}
		return e.run("relais inventory", "--project", project, "--ecosystem", "npm", "--profile", "production-legacy-peers").(reuse.Resident)
	}
	base := observe("installed", "1.0.0")
	if base.Profile != "production-legacy-peers" || base.Packages != 1 {
		t.Fatal(base)
	}
	e.args["baseline"] = e.write("deployment.json", base)
	e.args["head"] = e.write("candidate.lock", candidate("1.1.0"))
	if got := e.expect(relais.StatusReady); len(got.Changes) != 1 {
		t.Fatal(got)
	}
	e.deployed("new", "1.1.0")
	e.args["service"] = e.dir + "/new"
	deployed := observe("new", "1.1.0")
	save := func() {
		e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: e.now.Format(time.RFC3339), Inventory: deployed})
	}
	save()
	e.expect(relais.StatusEffective)
	deployed.Profile = "production"
	save()
	e.expect(relais.StatusIncomplete)
}

func TestProductionForecastCannotInventADevelopmentPackage(t *testing.T) {
	for _, kind := range []string{"optional", "detached", "development", "transitive development"} {
		t.Run(kind, func(t *testing.T) {
			e := productionExample(t)
			head := developmentOnly("1.1.0", "resident")
			pkgs := head["packages"].(map[string]any)
			root := pkgs[""].(map[string]any)
			path := "node_modules/tool"
			want := relais.StatusIncomplete
			switch kind {
			case "optional":
				root["optionalDependencies"] = map[string]string{"tool": "1.1.0"}
			case "detached":
				path = "node_modules/fix/node_modules/tool"
			case "development":
				root["devDependencies"].(map[string]string)["tool"] = "1.1.0"
				want = relais.StatusReady
			case "transitive development":
				path = "node_modules/resident/node_modules/tool"
				pkgs["node_modules/resident"].(map[string]any)["dependencies"] = map[string]string{"tool": "1.1.0"}
				want = relais.StatusReady
			}
			pkgs[path] = map[string]any{"version": "1.1.0", "resolved": archive("tool", "1.1.0"), "integrity": sri("1.1.0"), "dev": true}
			e.write("candidate.lock", head)
			got := e.expect(want)
			if want == relais.StatusIncomplete && !slices.Contains(got.Reasons, "inconsistent_production_graph") {
				t.Fatal(got)
			}
		})
	}
}

func TestOmittedDevelopmentMitigationIsIndependentOfTheProposedActions(t *testing.T) {
	e := productionExample(t)
	e.policy["name"] = "resident"
	e.policy["advisory"] = "CVE-2026-0001"
	e.policy["scripts"] = []string{"fix"}
	got := e.expect(relais.StatusIncomplete)
	if got.Mitigation.Status != relais.MitigationNotApplicable || !slices.Contains(got.Reasons, "script_review_required") || len(got.Changes) != 1 || got.State != relais.StateOpen {
		t.Fatal(got)
	}
	invalid := developmentOnly("1.1.0", "resident")
	invalid["packages"].(map[string]any)[""].(map[string]any)["dependencies"].(map[string]string)["resident"] = "1.0.0"
	e.write("candidate.lock", invalid)
	if got := e.expect(relais.StatusIncomplete); got.Mitigation.Status != relais.MitigationRecommended || !slices.Contains(got.Reasons, "inconsistent_production_graph") {
		t.Fatal(got)
	}
	// Unknown evidence must not turn a missing target into reassurance.
	e.policy["advisory"] = "CVE-2099-9999"
	delete(e.policy, "to")
	delete(e.args, "head")
	e.policy["scripts"] = []string{}
	if got := e.expect(relais.StatusIncomplete); got.Mitigation.Status != relais.MitigationRecommended {
		t.Fatal(got.Mitigation)
	}
}

func TestNoMitigationReliefForAnUnconfirmedVersion(t *testing.T) {
	for _, tier := range []string{"immediate", "emergency"} {
		t.Run(tier, func(t *testing.T) {
			e := setup(t)
			e.policy["from"] = "0.9.0"
			e.policy["advisory"] = "CVE-2099-9999"
			delete(e.policy, "to")
			delete(e.args, "head")
			if tier == "emergency" {
				e.policy["tier"] = tier
				delete(e.policy, "announced_for")
				delete(e.policy, "disclosed_at")
				e.policy["exposure_at"] = "2026-12-30T09:30:00Z"
			}
			if got := e.expect(relais.StatusIncomplete); got.State != relais.StateOpen || got.Mitigation.Status != relais.MitigationRecommended {
				t.Fatal(got.Mitigation)
			}
			if s := e.selectCandidates(); s.Mitigation != relais.MitigationRecommended || !slices.Contains(s.Reasons, "target_not_installed") {
				t.Fatal(s)
			}
		})
	}
}
