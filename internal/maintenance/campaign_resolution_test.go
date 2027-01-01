package maintenance

import (
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func TestCampaignRechecksRefusedTarget(t *testing.T) {
	for _, mode := range []string{
		"major", "removed", "added copy", "different integrity", "outside shortlist",
		"incompatible parent", "compatible parent", "untouched", "omitted selection",
	} {
		t.Run(mode, func(t *testing.T) {
			e := setup(t)
			args := e.npmCampaign()
			another := map[string]any{
				"tier": "routine", "ecosystem": "npm", "name": "resident", "from": "1.0.0", "scripts": []string{},
			}
			batch := []map[string]any{e.policy, another}
			watch := sas.Watch{SchemaVersion: 1, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
				{Name: "fix", Version: "1.0.0"},
				{Name: "fix", Version: "1.1.0", DisclosedAt: "2026-12-30T09:30:00Z"},
				{Name: "resident", Version: "1.0.0"}, {Name: "resident", Version: "1.2.0"}, {Name: "resident", Version: "2.0.0"},
			}}
			w := e.write("public.json", watch)
			obs := e.run("sas collect", "--watch", w)
			signed := e.run("sas sign", "--watch", w, "--input", e.write("obs.json", obs), "--key", e.dir+"/keys/private.pem")
			e.write("signed.json", signed)
			shortlist := `[{"name":"fix","version":"1.1.0"},{"name":"resident","version":"2.0.0"}]`
			want := 1
			if mode == "omitted selection" {
				shortlist = `[{"name":"fix","version":"1.1.0"},{"name":"resident","version":"1.2.0"}]`
				want = 2
			}
			versions := e.write("shortlist.json", shortlist)
			args = append(args, "--candidates", versions)
			before := e.campaignRun(args, batch)
			if before.Resolution == nil || len(before.Resolution.Requests) != want {
				t.Fatal("bad fixture")
			}
			candidate := npmLock("1.1.0")
			rows := candidate["packages"].(map[string]any)
			key := "node_modules/resident"
			change := func(version string) map[string]any {
				return map[string]any{"version": version, "resolved": archive("resident", version), "integrity": sri(version)}
			}
			switch mode {
			case "major":
				rows[key] = change("2.0.0")
			case "removed":
				delete(rows, key)
			case "added copy":
				rows["node_modules/fix/node_modules/resident"] = change("1.0.0")
			case "different integrity":
				rows[key].(map[string]any)["integrity"] = sri("1.2.0")
			case "outside shortlist":
				rows[key] = change("1.2.0")
			case "incompatible parent":
				rows["node_modules/fix"].(map[string]any)["dependencies"] = map[string]string{"resident": "^2"}
			case "compatible parent":
				rows["node_modules/fix"].(map[string]any)["dependencies"] = map[string]string{"resident": "^1"}
			case "omitted selection":
				root := rows[""].(map[string]any)
				root["dependencies"].(map[string]string)["resident"] = "1.2.0"
				e.write("candidate/package.json", root)
			}
			e.write("candidate/package-lock.json", candidate)
			after := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate")
			d := after.Targets[0].Recheck
			if d == nil {
				t.Fatal(after)
			}
			if mode == "untouched" || mode == "compatible parent" {
				if len(after.Holds) != 0 || d.Status != relais.StatusReady {
					t.Fatal("unchanged resident blocked")
				}
				return
			}
			hold, reason := "unselected_target_changed", "unselected_target_changed"
			switch mode {
			case "omitted selection":
				hold, reason = "selected_target_mismatch", "selected_target_not_verified"
			case "incompatible parent":
				hold, reason = "unselected_target_changed", "resolved_parent_constraint_mismatch"
			}
			if !slices.Contains(after.Holds, hold) || !slices.Contains(after.Targets[1].Reasons, reason) ||
				d.Status == relais.StatusReady || len(d.Exception.Covers) != 0 {
				t.Fatal(after.Holds, after.Targets[1].Reasons, d.Status, d.Exception.Covers)
			}
		})
	}
}

func TestCampaignRechecksAbsentNamedTarget(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	stale := map[string]any{
		"tier": "routine", "ecosystem": "npm", "name": "ghost", "from": "1.0.0", "scripts": []string{},
	}
	batch := []map[string]any{e.policy, stale}
	if got := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate"); len(got.Holds) != 0 {
		t.Fatal(got.Holds)
	}
	lock := npmLock("1.1.0")
	fix := lock["packages"].(map[string]any)["node_modules/fix"].(map[string]any)
	fix["dependencies"] = map[string]string{"ghost": "^1"}
	e.write("candidate/package-lock.json", lock)
	got := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate")
	d := got.Targets[0].Recheck
	if !slices.Equal(got.Holds, []string{"unselected_target_changed"}) ||
		!slices.Contains(got.Targets[1].Reasons, "parent_target_missing") ||
		d == nil || d.Status != relais.StatusIncomplete || len(d.Exception.Covers) != 0 {
		t.Fatal(got.Holds, got.Targets[1].Reasons, d)
	}
}

func TestCampaignRechecksUnnamedDependencies(t *testing.T) {
	for _, test := range []struct {
		name, before, after, version, hold string
		nested                             bool
	}{
		{"stale lock", "~1.0.0", "~1.0.0", "1.2.0", "unnamed_constraint_mismatch", false},
		// npm 11.21.3 resolved this pair with --package-lock-only against
		// the fixture registry. Only fix changed its direct requirement.
		{"compatible update", "~1.0.0", "^1.2.0", "1.2.0", "", false},
		{"existing mismatch", "^2", "^2", "1.0.0", "", false},
		{"existing gap", "stable", "stable", "1.0.0", "", false},
		{"new restriction", "^1", "^2", "1.0.0", "unnamed_constraint_mismatch", false},
		{"unsupported range", "stable", "stable", "1.2.0", "unnamed_constraint_unverified", false},
		{"nested compatible", "~1.0.0", "^1.2", "1.2.0", "", true},
		{"nested mismatch", "~1.0.0", "~1.0.0", "1.2.0", "unnamed_constraint_mismatch", true},
		{"missing required", "^1", "^1", "", "unnamed_required_missing", false},
		{"deliberate removal", "^1", "", "", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := setup(t)
			args := e.npmCampaign()
			watch := sas.Watch{SchemaVersion: 1, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
				{Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0", DisclosedAt: "2026-12-30T09:30:00Z"},
				{Name: "resident", Version: "1.0.0"}, {Name: "resident", Version: "1.2.0"},
			}}
			w := e.write("public.json", watch)
			obs := e.run("sas collect", "--watch", w)
			e.write("signed.json", e.run("sas sign", "--watch", w, "--input", e.write("obs.json", obs), "--key", e.dir+"/keys/private.pem"))
			write := func(dir, version, requirement, resident string) {
				lock := npmLock(version)
				lock["requires"] = true
				rows := lock["packages"].(map[string]any)
				root := rows[""].(map[string]any)
				key := "node_modules/resident"
				if !test.nested {
					delete(root["dependencies"].(map[string]string), "resident")
				} else if dir == "candidate" {
					// The root still needs the hoisted copy at exactly 1.0.0.
					key = "node_modules/fix/" + key
				}
				if requirement != "" {
					rows["node_modules/fix"].(map[string]any)["dependencies"] = map[string]string{"resident": requirement}
				}
				if resident == "" {
					delete(rows, key)
				} else {
					rows[key] = map[string]any{"version": resident, "resolved": archive("resident", resident), "integrity": sri(resident)}
				}
				e.write(dir+"/package.json", root)
				e.write(dir+"/package-lock.json", lock)
			}
			write("installed", "1.0.0", test.before, "1.0.0")
			write("candidate", "1.1.0", test.after, test.version)
			e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
			got := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate")
			d := got.Targets[0].Recheck
			if d == nil || got.Targets[0].Choice.Selected() != "1.1.0" {
				t.Fatal(got)
			}
			if test.hold == "" {
				if len(got.Holds) != 0 || d.Status != relais.StatusReady || d.Target.Status != relais.TargetPresent || len(d.Exception.Covers) == 0 {
					t.Fatal(got.Holds, d.Status, d.Reasons, d.Coverage, d.Exception)
				}
			} else if !slices.Equal(got.Holds, []string{test.hold}) || d.Status != relais.StatusIncomplete || len(d.Exception.Covers) != 0 {
				t.Fatal(got.Holds, d.Status, d.Reasons, d.Exception)
			}
			var want []constraintIssue
			switch test.hold {
			case "":
			case "unnamed_required_missing":
				want = []constraintIssue{{test.hold, 1, "dependencies"}}
			default:
				want = []constraintIssue{{test.hold, 2, ""}}
			}
			if !slices.Equal(got.ConstraintIssues, want) {
				t.Fatalf("locations %v, want %v", got.ConstraintIssues, want)
			}
		})
	}
}

func TestCampaignRechecksUnnamedComposerDependencies(t *testing.T) {
	c := composerCase(t)
	for _, v := range []string{"1.0.0", "1.2.0"} {
		c.write(v+"/composer.json", `{"require":{"acme/lib":"^1"}}`)
	}
	args := append(slices.Clone(c.args), "--scope", "subset")
	write := func(dir, version, require, conflict string) {
		content, err := os.ReadFile(c.dir + "/" + dir + "/composer.lock")
		if err != nil {
			t.Fatal(err)
		}
		var lock map[string]any
		if err := json.Unmarshal(content, &lock); err != nil {
			t.Fatal(err)
		}
		packages := lock["packages"].([]any)
		parent := packages[0].(map[string]any)
		parent["require"] = map[string]string{"acme/helper": require}
		parent["conflict"] = map[string]string{"acme/helper": conflict}
		lock["packages"] = packages[:2]
		if version != "" {
			lock["packages"] = append(packages[:2], map[string]any{"name": "acme/helper", "version": version})
		}
		c.write(dir+"/composer.lock", lock)
	}
	write("1.0.0", "1.0.0", "~1.0.0", "^2")
	for _, test := range []struct{ require, conflict, hold string }{
		{"^1", "^2", ""},
		{"~1.0.0", "^2", "unnamed_constraint_mismatch"},
		{"^1", ">=1.2", "unnamed_constraint_mismatch"},
		{"^1@stable", "^2", "unnamed_constraint_unverified"},
		{"^1@stable", ">=1.2", "unnamed_constraint_mismatch"},
	} {
		write("1.2.0", "1.2.0", test.require, test.conflict)
		got := c.campaignRun(args, c.policy, "--candidate", c.dir+"/1.2.0")
		if got.Targets[0].Recheck == nil || test.hold == "" && len(got.Holds) != 0 ||
			test.hold != "" && !slices.Equal(got.Holds, []string{test.hold}) {
			t.Fatal(test, got.Holds, got.Targets[0].Coverage)
		}
	}
	write("1.2.0", "", "^1", "^2")
	got := c.campaignRun(args, c.policy, "--candidate", c.dir+"/1.2.0")
	if !slices.Equal(got.Holds, []string{"unnamed_required_missing"}) ||
		!slices.Equal(got.ConstraintIssues, []constraintIssue{{"unnamed_required_missing", 1, "require"}}) {
		t.Fatal(got.Holds, got.ConstraintIssues)
	}
}

func TestCampaignKeepsRangedNPMRoot(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	for dir, version := range map[string]string{"installed": "1.0.0", "candidate": "1.1.0"} {
		lock := npmLock(version)
		manifest := lock["packages"].(map[string]any)[""].(map[string]any)
		manifest["dependencies"].(map[string]string)["fix"] = "^1.0.0"
		e.write(dir+"/package.json", manifest)
		e.write(dir+"/package-lock.json", lock)
	}
	e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	before := e.campaignRun(args, e.policy)
	if before.Resolution == nil || len(before.Resolution.Requests) != 1 || before.Resolution.Renovate != nil {
		t.Fatal(before)
	}
	r := before.Resolution.Requests[0]
	if !r.Direct || r.Operand != "" || r.To != "1.1.0" || len(r.Edits) != 0 {
		t.Fatal(r)
	}
	after := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate")
	if d := after.Targets[0].Recheck; d == nil || d.Status != relais.StatusReady || len(after.Holds) != 0 {
		t.Fatal(after)
	}
}

func TestCampaignRechecksUnselectedComposerTarget(t *testing.T) {
	c := composerCase(t)
	for _, v := range []string{"1.0.0", "1.2.0"} {
		c.write(v+"/composer.json", `{"require":{"acme/lib":"^1.0"}}`)
	}
	args := append(slices.Clone(c.args), "--scope", "subset", "--candidates", c.write("empty.json", `[]`))
	for _, v := range []string{"1.0.0", "1.2.0"} {
		changed := v != "1.0.0"
		out := c.campaignRun(args, c.policy, "--candidate", c.dir+"/"+v)
		if slices.Contains(out.Holds, "unselected_target_changed") != changed ||
			slices.Contains(out.Targets[0].Reasons, "unselected_target_changed") != changed ||
			out.Targets[0].Recheck != nil {
			t.Fatal(out)
		}
	}
}

func TestCampaignExistingGapDoesNotHideNewConstraints(t *testing.T) {
	c := composerCase(t)
	// This unsupported stability flag predates the campaign. Leave the
	// installed target alone and vary only its parent's requirements.
	manifest := `{"require":{"acme/lib":"^1.0@stable"}}`
	c.write("1.0.0/composer.json", manifest)
	c.write("candidate/composer.json", manifest)
	args := append(slices.Clone(c.args), "--scope", "subset", "--candidates", c.write("empty.json", `[]`))
	raw, err := os.ReadFile(c.dir + "/1.0.0/composer.lock")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ section, expression, reason string }{
		{"conflict", "<1.4", "resolved_project_conflict"},
		{"conflict", "^2", ""},
		{"require", "^2", "resolved_parent_constraint_mismatch"},
		{"require", "^1", ""},
	} {
		var lock map[string]any
		if err := json.Unmarshal(raw, &lock); err != nil {
			t.Fatal(err)
		}
		parent := lock["packages"].([]any)[1].(map[string]any)
		parent[test.section] = map[string]string{"acme/lib": test.expression}
		c.write("candidate/composer.lock", lock)
		got := c.campaignRun(args, c.policy, "--candidate", c.dir+"/candidate")
		if test.reason == "" {
			if len(got.Holds) != 0 {
				t.Fatal(test, got.Holds)
			}
		} else if !slices.Equal(got.Holds, []string{"unselected_target_changed"}) || !slices.Contains(got.Targets[0].Reasons, test.reason) {
			t.Errorf("%v: holds %v, reasons %v", test, got.Holds, got.Targets[0].Reasons)
		}
	}
	// A lock may declare a virtual package that the ZIP did not provide.
	// That unrelated evidence gap cannot erase a new direct conflict.
	var lock map[string]any
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatal(err)
	}
	rows := lock["packages"].([]any)
	rows[0].(map[string]any)["provide"] = map[string]string{"acme/interface": "1.0.0"}
	c.write("1.0.0/composer.lock", lock)
	rows[1].(map[string]any)["conflict"] = map[string]string{"acme/lib": "<1.4"}
	c.write("candidate/composer.lock", lock)
	got := c.campaignRun(args, c.policy, "--candidate", c.dir+"/candidate")
	if !slices.Contains(got.Targets[0].Reasons, "resolved_project_conflict") {
		t.Fatal(got.Holds, got.Targets[0].Reasons)
	}
}

func TestCampaignRanksOnlyStagedComposerReleases(t *testing.T) {
	c := composerCase(t)
	c.write("1.0.0/composer.json", `{"require":{"acme/lib":"^1"}}`)
	// Drop the path package to exercise a complete deployment inventory.
	for _, file := range []string{"composer.lock", "vendor/composer/installed.json"} {
		path := c.dir + "/1.0.0/" + file
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var data map[string]any
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		data["packages"] = data["packages"].([]any)[:1]
		if file != "composer.lock" {
			data["dev"] = true
		}
		c.write(path, data)
	}
	c.write("1.0.0/vendor/autoload.php", "")
	c.write("1.0.0/vendor/composer/autoload_real.php", "")
	c.now = c.now.Add(9 * 24 * time.Hour)
	w := c.dir + "/composer-watch.json"
	obs := c.run("sas collect", "--watch", w).(sas.Snapshot)
	signed := c.run("sas sign", "--watch", w, "--input", c.write("older.json", obs), "--key", c.dir+"/keys/private.pem")
	c.write("composer-signed.json", signed)
	inv := c.run("relais inventory", "--project", c.dir+"/1.0.0", "--ecosystem", "composer")
	args := append(slices.Clone(c.args), "--baseline", c.write("inventory.json", inv))
	routine := map[string]any{"ecosystem": "composer", "name": "acme/lib", "from": "1.0.0", "tier": "routine", "scripts": []string{}}
	before := c.campaignRun(args, routine)
	if before.Resolution == nil || before.Targets[0].Choice.Normal != "1.2.0" {
		t.Fatal(before.Targets[0])
	}
	c.write("archives/"+c.archive["1.2.0"].SHA256+".zip", "changed")
	after := c.campaignRun(args, routine)
	if after.Resolution == nil || after.Targets[0].Choice.Normal != "1.1.0" ||
		after.Resolution.Requests[0].To != "1.1.0" || !slices.Contains(after.Targets[0].Choice.Options[0].Excluded, "unverified_staged_archives") {
		t.Fatal(after.Targets[0])
	}
	c.write("archives/"+c.archive["1.0.0"].SHA256+".zip", "changed")
	if current := c.campaignRun(args, routine); current.Resolution != nil || current.Targets[0].Choice.Selected() != "" {
		t.Fatal(current.Targets[0])
	}
}
