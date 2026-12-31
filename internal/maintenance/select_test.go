package maintenance

import (
	"context"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/sas/catalog"
)

func (e *example) selectCandidates() selection {
	e.t.Helper()
	args := []string{"--policy", e.write("select.json", e.policy), "--project", e.args["project"], "--baseline", e.args["baseline"]}
	if e.args["bundle"] != "" {
		args = append(args, "--bundle", e.args["bundle"], "--trust", e.args["trust"])
	}
	return e.run("relais select", args...).(selection)
}

func TestSignedSelectionBeforeTheResolver(t *testing.T) {
	e := setup(t)
	delete(e.policy, "scripts")
	delete(e.policy, "to")
	delete(e.args, "head")
	d := e.selectCandidates()
	if len(d.Candidates) != 1 || d.Candidates[0].Version != "1.1.0" || d.Candidates[0].Status != relais.NeedsDelta || d.Candidates[0].NormalAgeAt != "2027-01-06T09:45:00Z" ||
		d.Authority != "none" || d.Baseline != "deployment" || d.Candidates[0].SHA256 == "" {
		t.Fatal(d)
	}
	e.write("config/run/config.json", `{"install":{"cooldown_security_fix":"enforce"}}`)
	d = e.selectCandidates()
	if len(d.Candidates) != 1 || d.Candidates[0].Status != relais.StatusWaiting {
		t.Fatal(d)
	}
	// The same evidence has no target on the updated service.
	e.args["project"] = e.project("other", "1.1.0")
	e.args["baseline"] = e.write("other-inventory", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	d = e.selectCandidates()
	if len(d.Candidates) != 0 || d.Mitigation != relais.MitigationNotApplicable || len(d.Reasons) != 1 || d.Reasons[0] != "target_not_installed" {
		t.Fatal(d)
	}
}

func TestSelectionRemainsOpenOnGaps(t *testing.T) {
	for reason, edit := range map[string]func(*example){
		"missing_sas_observation":               func(e *example) { delete(e.args, "bundle") },
		"unverified_or_expired_sas_observation": func(e *example) { e.now = e.now.Add(7 * time.Hour) },
		"recheck_after_disclosure":              func(e *example) { e.now = e.now.Add(time.Minute); e.policy["disclosed_at"] = "2026-12-30T10:01:00Z" },
		"resident_inventory_mismatch":           func(e *example) { e.write("installed/node_modules/resident/index.js", "drift") },
		"no_fix_candidate":                      func(e *example) { e.policy["to"] = "1.2.0" },
		"local_blocklist":                       func(e *example) { e.runner.Blocked = func(string, string) (bool, error) { return true, nil } },
	} {
		t.Run(reason, func(t *testing.T) {
			e := setup(t)
			edit(e)
			d := e.selectCandidates()
			if len(d.Candidates) != 0 || d.Mitigation != relais.MitigationRecommended || len(d.Reasons) != 1 || d.Reasons[0] != reason {
				t.Fatal(d)
			}
		})
	}
}

func TestLauncherSelectionNeverOffersThePlatformBinary(t *testing.T) {
	for _, test := range []struct{ label, want, reason string }{
		{"observed", relais.NeedsDelta, "verify_complete_delta"},
		{"late", relais.StatusIncomplete, "optional_package_incomplete"},
		{"blocked", relais.StatusBlocked, "blocklist_match_in_evidence"},
		{"local", relais.StatusBlocked, "blocklist_match_in_evidence"},
	} {
		t.Run(test.label, func(t *testing.T) {
			e := setup(t)
			delete(e.policy, "to")
			delete(e.policy, "scripts")
			const binary = "1.1.0-linux-x64"
			public := []sas.Target{
				{Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0"}, {Name: "fix", Priority: true},
				{Name: "fix", NPMOptionalOf: "fix", NPMInstallAs: "payload"},
			}
			if test.label != "late" {
				public = append(public, sas.Target{Name: "fix", Version: binary})
			}
			o := &e.runner.Origin
			lookup := o.Lookup
			o.LookupOptionals = func(ctx context.Context, r sas.Target, _ []catalog.NPMOptional, now time.Time) (sas.Artifact, []string, error) {
				a, err := lookup(ctx, "npm", r, now)
				return a, []string{binary}, err
			}
			o.AliasBlocked = func(_, name string) (bool, error) { return name == "payload" && test.label == "blocked", nil }
			o.Lookup = func(ctx context.Context, eco string, r sas.Target, now time.Time) (sas.Artifact, error) {
				if r.Version == binary && test.label == "late" {
					return sas.Artifact{}, catalog.ErrUnlisted
				}
				a, err := lookup(ctx, eco, r, now)
				if r.Version == binary {
					a.PublishedAt = "2026-12-30T09:49:00Z"
				}
				return a, err
			}
			watch := sas.Watch{SchemaVersion: 1, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: public}
			w := e.write("public.json", watch)
			obs := e.run("sas collect", "--watch", w).(sas.Snapshot)
			e.args["bundle"] = e.write("new.json", e.run("sas sign", "--watch", w, "--input", e.write("obs.json", obs), "--key", e.dir+"/keys/private.pem"))
			if test.label == "local" {
				e.runner.Blocked = func(_, name string) (bool, error) { return name == "payload", nil }
			}
			d := e.selectCandidates()
			if len(d.Candidates) != 1 || d.Candidates[0].Version != "1.1.0" || d.Candidates[0].Status != test.want || !slices.Contains(d.Candidates[0].Reasons, test.reason) {
				t.Fatalf("wrong replacement or lost platform checks: %+v", d)
			}
			c := d.Candidates[0]
			if c.NPMGroup == nil || c.NPMGroup.NormalAgeAt != c.NormalAgeAt ||
				test.label == "late" && c.NormalAgeAt != "" ||
				test.label != "late" && c.NormalAgeAt != "2027-01-06T09:49:00Z" {
				t.Fatal("age does not cover the requested releases", c)
			}
		})
	}
}
