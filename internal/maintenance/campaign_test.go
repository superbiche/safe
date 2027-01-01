package maintenance

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func (e *example) campaignRun(args []string, policy any, extra ...string) campaignReport {
	e.t.Helper()
	argv := append(slices.Clone(args), "--policy", e.write("campaign.json", policy))
	out := e.run("relais campaign", append(argv, extra...)...).(campaignReport)
	if out.Authority != "none" || out.Mode != "observer" || out.State != "open" || out.Prompts != 0 ||
		out.Stage == "recheck" && out.Resolution != nil || len(out.Holds) != 0 && out.Resolution != nil || len(out.Targets) == 0 {
		e.t.Fatal("invalid campaign output", out)
	}
	return out
}

func (e *example) npmCampaign() []string {
	delete(e.policy, "to")
	for dir, v := range map[string]string{"installed": "1.0.0", "candidate": "1.1.0"} {
		lock := npmLock(v)
		e.write(dir+"/package.json", lock["packages"].(map[string]any)[""])
		e.write(dir+"/package-lock.json", lock)
	}
	return []string{"--project", e.args["project"], "--baseline", e.args["baseline"], "--bundle", e.args["bundle"], "--trust", e.args["trust"], "--pins", "update"}
}

func TestCampaignBatchPinsAndRecheck(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	another := map[string]any{"tier": "routine", "ecosystem": "npm", "name": "resident", "from": "1.0.0", "scripts": []string{}}
	batch := []map[string]any{e.policy, another}
	pinned := e.campaignRun(args[:len(args)-2], batch)
	if pinned.Resolution != nil || !slices.Contains(pinned.Targets[0].Choice.Options[0].Excluded, "root_pin_change_required") {
		t.Fatal(pinned)
	}
	before := e.campaignRun(args, batch)
	if before.Scope != "deployment" || before.Stage != "selection" || len(before.Holds) != 0 ||
		before.Resolution == nil || !before.Resolution.RecheckRequired || len(before.Resolution.Requests) != 1 ||
		before.Targets[1].Choice.Selected() != "" || !slices.Contains(before.Targets[1].Coverage, "no_fix_candidate") ||
		before.Targets[1].Timing.CooldownDays != 7 || before.Targets[0].Choice.Expedited != "1.1.0" {
		t.Fatal(before)
	}
	request := before.Resolution.Requests[0]
	if request.Name != "fix" || request.From != "1.0.0" || request.To != "1.1.0" || !request.Direct || request.Operand != "fix@1.1.0" ||
		!request.BeforeCooldown || request.SHA256 != sas.Digest([]byte(archive("fix", "1.1.0"))) || request.Integrity != sri("1.1.0") ||
		!slices.Equal(request.Edits, []pinEdit{{"dependencies", "1.0.0", "1.1.0"}}) {
		t.Fatal(request)
	}
	after := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate")
	check := after.Targets[0].Recheck
	if len(after.Holds) != 0 || after.BaseSHA256 != before.BaseSHA256 || after.ManifestSHA256 != before.ManifestSHA256 ||
		after.HeadManifestSHA256 == "" || after.HeadSHA256 == "" || after.Snapshot != before.Snapshot ||
		check == nil || check.Authority != "none" || check.State != "open" || check.Status != relais.StatusReady ||
		check.Target.Status != relais.TargetPresent || check.Target.To != request.To || check.Snapshot != after.Snapshot ||
		check.HeadSHA256 != after.HeadSHA256 || after.Targets[1].Recheck != nil {
		t.Fatal(after, check)
	}
	e.policy["scripts"], another["scripts"] = []string{"resident"}, []string{"resident"}
	reviewed := e.campaignRun(args, batch, "--candidate", e.dir+"/candidate")
	d := reviewed.Targets[0].Recheck
	if d == nil || d.Status != relais.StatusNeedsReview || !slices.Equal(d.ScriptReviews, []string{"resident"}) {
		t.Fatal(d)
	}
}

func TestLocalCandidateSetOnlyNarrowsSignedChoices(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	selectFrom := func(s string) campaignReport {
		return e.campaignRun(args, e.policy, "--candidates", e.write("versions.json", s))
	}
	for _, s := range []string{`[]`, `[{"name":"fix","version":"1.0.9"}]`} {
		report := selectFrom(s)
		if report.Resolution != nil || report.CandidatesSHA256 != sas.Digest([]byte(s)) || !slices.Contains(report.Targets[0].Choice.Options[0].Excluded, "outside_campaign") {
			t.Fatal(report)
		}
	}
	out := selectFrom(`[{"name":"fix","version":"1.0.9"},{"name":"fix","version":"1.1.0"}]`)
	if out.Resolution == nil || out.Resolution.Renovate == nil || !slices.Equal(out.Targets[0].Unobserved, []string{"1.0.9"}) {
		t.Fatal(out)
	}
	rules := out.Resolution.Renovate
	if rules.DryRun != "lookup" || len(rules.PackageRules) != 1 {
		t.Fatal(rules)
	}
	rule := rules.PackageRules[0]
	if !slices.Equal(rule.MatchFileNames, []string{"package.json"}) || !slices.Equal(rule.MatchManagers, []string{"npm"}) ||
		!slices.Equal(rule.MatchPackageNames, []string{"fix"}) || rule.MatchCurrentValue != `/^1\.0\.0$/` || rule.AllowedVersions != `/^1\.1\.0$/` {
		t.Fatal(rule)
	}
	for _, bad := range []string{`[{"name":"fix","version":"latest"}]`, `[{"name":"fix","version":"1.1.0","source":"DO_NOT_ECHO"}]`,
		`[{"name":"fix","version":"1.1.0"},{"name":"fix","version":"1.1.0"}]`, `[{"name":"other","version":"1.1.0"}]`, `null`, `{}`} {
		argv := append(slices.Clone(args), "--policy", e.write("p.json", e.policy), "--candidates", e.write("versions.json", bad))
		if _, err := e.runner.execute(t.Context(), "relais campaign", argv); err == nil || strings.Contains(err.Error(), "DO_NOT_ECHO") {
			t.Fatal(bad, err)
		}
	}
}

func TestCampaignTransitiveNPMNeverAddsARoot(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	for dir, v := range map[string]string{"installed": "1.0.0", "candidate": "1.1.0"} {
		lock := npmLock(v)
		rows := lock["packages"].(map[string]any)
		delete(rows[""].(map[string]any)["dependencies"].(map[string]string), "fix")
		rows["node_modules/resident"].(map[string]any)["dependencies"] = map[string]string{"fix": "^1"}
		e.write(dir+"/package.json", rows[""])
		e.write(dir+"/package-lock.json", lock)
	}
	e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	out := e.campaignRun(args, e.policy)
	if out.Resolution == nil || len(out.Resolution.Requests) != 1 || out.Resolution.Renovate != nil {
		t.Fatal(out)
	}
	request := out.Resolution.Requests[0]
	if request.Operand != "" || request.Direct || request.To != "1.1.0" || len(request.Edits) != 0 {
		t.Fatal(request)
	}
	after := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate")
	if d := after.Targets[0].Recheck; d == nil || d.Target.Status != relais.TargetPresent || len(after.Holds) != 0 {
		t.Fatal(after, d)
	}
}

func TestCampaignNoSilentSubstitution(t *testing.T) {
	for test, edit := range map[string]func(*example){
		"another version": func(e *example) { e.write("candidate/package-lock.json", npmLock("1.0.0")) },
		"different origin": func(e *example) {
			m := npmLock("1.1.0")
			m["packages"].(map[string]any)["node_modules/fix"].(map[string]any)["integrity"] = sri("1.5.0")
			e.write("candidate/package-lock.json", m)
		},
		"wider spec": func(e *example) {
			m := npmLock("1.1.0")
			root := m["packages"].(map[string]any)[""].(map[string]any)
			root["dependencies"].(map[string]string)["fix"] = "^1.1.0"
			e.write("candidate/package-lock.json", m)
			e.write("candidate/package.json", root)
		},
		"new parent restriction": func(e *example) {
			m := npmLock("1.1.0")
			m["packages"].(map[string]any)["node_modules/resident"].(map[string]any)["dependencies"] = map[string]string{"fix": "1.0.0"}
			e.write("candidate/package-lock.json", m)
		},
		"extra project script": func(e *example) {
			e.write("candidate/package.json", `{"name":"project","dependencies":{"fix":"1.1.0","resident":"1.0.0"},"scripts":{"postinstall":"DO_NOT_ECHO"}}`)
		},
		"new script before campaign": func(e *example) {
			e.write("installed/package.json", `{"name":"project","dependencies":{"fix":"1.0.0","resident":"1.0.0"},"scripts":{"postinstall":"DO_NOT_ECHO"}}`)
		},
	} {
		t.Run(test, func(t *testing.T) {
			e := setup(t)
			args := e.npmCampaign()
			edit(e)
			after := e.campaignRun(args, e.policy, "--candidate", e.dir+"/candidate")
			if d := after.Targets[0].Recheck; d == nil || d.Status == relais.StatusReady || len(d.Exception.Covers) != 0 {
				t.Fatal(after, d)
			}
			raw, err := json.Marshal(after)
			if err != nil || strings.Contains(string(raw), "DO_NOT_ECHO") {
				t.Fatal("manifest disclosure")
			}
		})
	}
}

func TestCampaignHoldsAndLocalPolicy(t *testing.T) {
	for reason, edit := range map[string]func(*example){
		"unverified_or_expired_sas_observation": func(e *example) { e.now = e.now.Add(7 * time.Hour) },
		"installed_manifest_unavailable": func(e *example) {
			if err := os.Remove(e.dir + "/installed/package.json"); err != nil {
				t.Fatal(err)
			}
		},
		"installed_unsupported_manifest": func(e *example) { e.write("installed/package.json", `{"dependencies":{},"dependencies":{}}`) },
		"local_blocklist": func(e *example) {
			e.runner.Blocked = func(_, name string) (bool, error) { return name == "resident", nil }
		},
		"local_blocklist_unreadable": func(e *example) {
			e.runner.Blocked = func(string, string) (bool, error) { return false, os.ErrPermission }
		},
		"blocked_artifact": func(e *example) {
			signals := e.runner.Origin.Signals
			e.runner.Origin.Signals = func(ctx context.Context, eco string, rows []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
				result, err := signals(ctx, eco, rows)
				for i, r := range rows {
					if r.Name == "resident" {
						result[i].OSV.Advisories[0].Malware = true
					}
				}
				return result, err
			}
			e.collect()
		},
	} {
		t.Run(reason, func(t *testing.T) {
			e := setup(t)
			args := e.npmCampaign()
			edit(e)
			out := e.campaignRun(args, e.policy)
			clock := out.Targets[0].Timing
			if !slices.Contains(out.Holds, reason) || out.Targets[0].Mitigation != relais.MitigationRecommended || clock.StartedAt == nil || *clock.StartedAt != "2026-12-30T09:30:00Z" || clock.Deadline != nil || out.Resolution != nil {
				t.Fatal(out)
			}
		})
	}
	e := setup(t)
	args := e.npmCampaign()
	e.write("config/run/config.json", `{"install":{"cooldown_days":9,"cooldown_security_fix":"enforce"}}`)
	out := e.campaignRun(args, e.policy)
	if out.Resolution != nil || !out.Targets[0].Enforce || out.Targets[0].Choice.NextAt != "2027-01-08T09:45:00Z" {
		t.Fatal(out)
	}
}

func TestCampaignResponseStartsAtExposureOrDisclosure(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	delete(e.policy, "disclosed_at")
	prepare := e.campaignRun(args, e.policy)
	if prepare.Resolution != nil || prepare.Targets[0].Timing.Phase != relais.PhasePrepare ||
		prepare.Targets[0].Choice.Options[0].Status != relais.StatusPreparing {
		t.Fatal(prepare)
	}
	e.policy["disclosed_at"] = "2026-12-30T10:01:00Z"
	e.now = e.now.Add(time.Minute)
	later := e.campaignRun(args, e.policy)
	if later.Resolution != nil || !slices.Contains(later.Targets[0].Coverage, "recheck_after_disclosure") {
		t.Fatal(later)
	}
	delete(e.policy, "disclosed_at")
	delete(e.policy, "announced_for")
	e.policy["tier"], e.policy["exposure_at"] = "emergency", "2026-12-30T09:25:00Z"
	early := e.campaignRun(args, e.policy)
	if early.Resolution == nil || early.Targets[0].Choice.Expedited != "1.1.0" {
		t.Fatal(early)
	}
	e.now = e.now.Add(73 * time.Hour)
	late := e.campaignRun(args, e.policy)
	for _, out := range []campaignReport{early, late} {
		limit := out.Targets[0].Timing.Deadline
		if limit == nil || *limit != "2027-01-02T09:25:00Z" || out.Targets[0].Mitigation != relais.MitigationRecommended {
			t.Fatal(out)
		}
	}
	if late.Resolution != nil || !slices.Contains(late.Holds, "unverified_or_expired_sas_observation") {
		t.Fatal(late)
	}
}

func TestCampaignRequiresConsistentTargets(t *testing.T) {
	e := setup(t)
	args := e.npmCampaign()
	direct := maps.Clone(e.policy)
	delete(direct, "scripts")
	another := func(key string, value any) []map[string]any {
		p := maps.Clone(e.policy)
		p["name"] = "another"
		p[key] = value
		return []map[string]any{e.policy, p}
	}
	for i, policy := range []any{
		[]any{}, []any{e.policy, e.policy}, another("ecosystem", "composer"), another("scripts", []string{"other"}), another("cooldown_days", 10),
		another("to", "1.1.0"), another("verified_at", "2026-12-30T09:50:00Z"), direct, `[{"name":"fix","name":"DO_NOT_ECHO"}]`, `null`,
	} {
		argv := append(slices.Clone(args), "--policy", e.write("bad.json", policy), "--candidate", e.dir+"/candidate")
		if _, err := e.runner.execute(t.Context(), "relais campaign", argv); err == nil || strings.Contains(err.Error(), "DO_NOT_ECHO") {
			t.Fatal(i, err)
		}
	}
	for _, args2 := range [][]string{{"--head", "lock"}, {"--scope", "subset"}, {"--scope", "npm"}, {"--service", "rollout"}, {"--archives", "path"}, {"--pins", "all"}, {"--trust", "unrelated"}} {
		argv := append(slices.Clone(args), "--policy", e.write("p.json", e.policy))
		if _, err := e.runner.execute(t.Context(), "relais campaign", append(argv, args2...)); err == nil {
			t.Fatal(args2)
		}
	}
}

func TestCampaignMixedComposerMeasuredBeforeAndAfter(t *testing.T) {
	c := composerCase(t)
	for _, v := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		c.write(v+"/composer.json", `{"require":{"acme/lib":"^1.0"}}`)
	}
	args := append(slices.Clone(c.args), "--scope", "subset")
	before := c.campaignRun(args, c.policy)
	if before.Resolution == nil || len(before.Resolution.Requests) != 1 || before.Resolution.Requests[0].Operand != "acme/lib:1.2.0" ||
		!before.Resolution.Requests[0].BeforeCooldown || before.Targets[0].PackageExposure != "affected" || before.Targets[0].Uncovered != 1 ||
		!slices.Contains(before.Targets[0].Choice.Options[0].Reasons, "candidate_still_affected") {
		t.Fatal(before)
	}
	run := func(v string) campaignReport { return c.campaignRun(args, c.policy, "--candidate", c.dir+"/"+v) }
	other := run("1.1.0")
	if !slices.Contains(other.Targets[0].Reasons, "selected_target_not_verified") {
		t.Fatal(other)
	}
	after := run("1.2.0")
	d := after.Targets[0].Recheck
	if after.Scope != "subset" || d == nil || d.Status != relais.StatusIncomplete || d.Target.Status != relais.TargetPresent || len(d.Exception.Covers) != 0 ||
		!slices.Contains(d.Reasons, "partial_graph_scope") || len(after.Holds) != 0 || len(after.Targets[0].Reasons) != 0 {
		t.Fatal(d)
	}
	c.runner.Blocked = func(_, name string) (bool, error) { return name == "local/example", nil }
	if x := run("1.2.0"); !slices.Contains(x.Holds, "local_blocklist") {
		t.Fatal(x)
	}
	c.runner.Blocked = func(string, string) (bool, error) { return false, nil }
	c.write("1.0.0/vendor/acme/lib/src/lib.php", "changed")
	if x := c.campaignRun(args, c.policy); x.Resolution != nil || !slices.Contains(x.Targets[0].Coverage, "installed_archive_files_unverified") {
		t.Fatal(x)
	}
}
