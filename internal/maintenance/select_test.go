package maintenance

import (
	"context"
	"encoding/json"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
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

func TestCleanTargetRequiresCheckingInstalledSiblings(t *testing.T) {
	for _, sibling := range []bool{false, true} {
		e := setup(t)
		original := e.runner.Origin.Signals
		e.runner.Origin.Signals = func(ctx context.Context, eco string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
			rows, err := original(ctx, eco, items)
			for i, item := range items {
				switch {
				case item.Name == "fix" && item.Version == "1.0.0":
					rows[i].OSV.Advisories = []cidelta.AdvisoryHit{}
				case item.Name == "fix" && item.Version == "1.1.0":
					// The witness establishes that this advisory is known.
					rows[i].OSV.Advisories = []cidelta.AdvisoryHit{{ID: "GHSA-example", Severity: "moderate", Aliases: []string{"CVE-2026-1234"}}}
				case sibling && item.Name == "resident":
					rows[i].OSV.Advisories = []cidelta.AdvisoryHit{{ID: "GHSA-example", Severity: "high", Aliases: []string{}}}
				}
			}
			return rows, err
		}
		e.collect()
		out := e.selectCandidates()
		if len(out.Candidates) != 1 || !slices.Contains(out.Candidates[0].Reasons, "baseline_not_affected") {
			t.Fatal(out)
		}
		if sibling {
			if out.Mitigation != relais.MitigationRecommended || !slices.Contains(out.Reasons, "verify_other_exposure") {
				t.Fatal("overlooked an installed advisory alias", out)
			}
		} else if out.Mitigation != relais.MitigationNotApplicable || len(out.Reasons) != 0 {
			t.Fatal("complete clean installation kept open", out)
		}
	}
}

func TestLauncherSelectionNeverOffersThePlatformBinary(t *testing.T) {
	for _, test := range []struct{ label, want, reason string }{
		{"observed", relais.NeedsDelta, "verify_complete_delta"},
		{"late", relais.StatusIncomplete, "optional_package_incomplete"},
		{"moving unavailable", relais.StatusIncomplete, "optional_package_incomplete"},
		{"pin unavailable", relais.StatusIncomplete, "optional_package_incomplete"},
		{"pin independent", relais.NeedsDelta, "verify_complete_delta"},
		{"unrelated pin", relais.NeedsDelta, "verify_complete_delta"},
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
			if test.label == "pin unavailable" {
				public[3].NPMOptionalOf = "fix@1.1.0"
			}
			if test.label == "pin independent" {
				public = append(public, sas.Target{Name: "fix", NPMOptionalOf: "fix@1.1.0", NPMInstallAs: "payload"})
			}
			if test.label == "unrelated pin" {
				public = append(public, sas.Target{Name: "fix", Version: "1.2.0"}, sas.Target{Name: "other", NPMOptionalOf: "fix@1.2.0"})
			}
			if test.want != relais.StatusIncomplete {
				public = append(public, sas.Target{Name: "fix", Version: binary})
			}
			o := &e.runner.Origin
			lookup := o.Lookup
			o.LookupOptionals = func(ctx context.Context, r sas.Target, _ []catalog.NPMOptional, now time.Time) (sas.Artifact, []string, error) {
				if (test.label == "moving unavailable" || test.label == "pin independent") && r.Version == "" ||
					test.label == "pin unavailable" && r.Version == "1.1.0" || r.Version == "1.2.0" {
					return sas.Artifact{}, nil, catalog.ErrUnavailable
				}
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
			raw, err := json.Marshal(c)
			var fields map[string]any
			if err != nil || json.Unmarshal(raw, &fields) != nil || test.want == relais.StatusIncomplete && fields["normal_age_at"] != nil {
				t.Fatal("an incomplete date is not a timestamp", string(raw))
			}
			if c.NPMGroup == nil || c.NPMGroup.NormalAgeAt != c.NormalAgeAt ||
				test.want == relais.StatusIncomplete && c.NormalAgeAt != "" ||
				test.want != relais.StatusIncomplete && c.NormalAgeAt != "2027-01-06T09:49:00Z" {
				t.Fatal("age does not cover the requested releases", c)
			}
		})
	}
}

func TestToolSelectionDistinguishesResidentAdvisories(t *testing.T) {
	for _, tc := range []struct{ mode, want, reason string }{
		{"existing", relais.NeedsDelta, "verify_complete_delta"},
		{"same name", relais.NeedsDelta, "verify_complete_delta"},
		{"clean alias", relais.NeedsDelta, "verify_complete_delta"},
		{"shared alias", relais.NeedsDelta, "verify_complete_delta"},
		{"absent optional", relais.StatusBlocked, "introduced_adverse_advisory"},
		{"omitted dev", relais.StatusBlocked, "introduced_adverse_advisory"},
		{"new high", relais.StatusBlocked, "introduced_adverse_advisory"},
		{"missing OSV", relais.StatusIncomplete, "evidence_coverage_gap"},
		{"missing Grype", relais.StatusIncomplete, "evidence_coverage_gap"},
		{"malware and gap", relais.StatusBlocked, "malware_in_evidence"},
		{"different name gap", relais.StatusBlocked, "introduced_adverse_advisory"},
		{"different source", relais.StatusIncomplete, "companion_baseline_unverified"},
		{"missing", relais.StatusIncomplete, "companion_baseline_unverified"},
		{"malware", relais.StatusBlocked, "malware_in_evidence"},
		// Moving a CVE from the launcher to a different package
		// introduces a new (package, advisory) pair.
		{"same CVE on different package", relais.StatusBlocked, "introduced_adverse_advisory"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			e := setup(t)
			if tc.mode == "omitted dev" {
				e.args["baseline"] = e.write("production.json", e.deployed("installed", "1.0.0"))
			}
			delete(e.policy, "scripts")
			delete(e.policy, "to")
			name, from := "resident", "1.0.0"
			if tc.mode == "same name" || tc.mode == "absent optional" || tc.mode == "clean alias" || tc.mode == "shared alias" {
				name, from = "fix", "1.0.0-linux-x64"
				lock := npmLock("1.0.0")
				pkgs := lock["packages"].(map[string]any)
				pkgs["node_modules/fix"].(map[string]any)["optionalDependencies"] = map[string]string{"payload": "npm:fix@" + from}
				pkgs["node_modules/payload"] = map[string]any{"name": "fix", "version": from, "optional": tc.mode != "shared alias", "resolved": archive("fix", from), "integrity": sri(from)}
				e.write("installed/package-lock.json", lock)
				if tc.mode != "absent optional" {
					e.write("installed/node_modules/payload/package.json", map[string]string{"name": "fix", "version": from})
				}
				e.args["baseline"] = e.write("measured.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
			}
			const to = "1.1.0-linux-x64"
			watch := sas.Watch{SchemaVersion: 1, Platform: runtime.GOOS + "/" + runtime.GOARCH, Ecosystem: "npm", Public: []sas.Target{
				{Name: "fix", Version: "1.0.0"}, {Name: "fix", Priority: true}, {Name: name, NPMOptionalOf: "fix", NPMInstallAs: "payload"},
			}}
			if tc.mode != "missing" {
				// Operators add the exact registry coordinates from a draft.
				// The draft must never reveal the project's local aliases.
				draft := e.run("relais watch", "--project", e.args["project"], "--ecosystem", "npm").(sas.Draft)
				exact := sas.Target{Name: name, Version: from}
				if !slices.Contains(draft.Requests, exact) || slices.ContainsFunc(draft.Requests, func(r sas.Target) bool {
					return r.Name == "payload" || r.NPMInstallAs != "" || r.NPMOptionalOf != ""
				}) {
					t.Fatal("unexpected draft", draft)
				}
				watch.Public = append(watch.Public, exact)
			}
			o := &e.runner.Origin
			o.AliasBlocked = e.runner.Blocked
			lookup := o.Lookup
			o.LookupOptionals = func(ctx context.Context, r sas.Target, _ []catalog.NPMOptional, now time.Time) (sas.Artifact, []string, error) {
				a, err := lookup(ctx, "npm", r, now)
				return a, []string{to}, err
			}
			o.Lookup = func(ctx context.Context, eco string, r sas.Target, now time.Time) (sas.Artifact, error) {
				a, err := lookup(ctx, eco, r, now)
				if r.Name == name && r.Version == from && tc.mode == "different source" {
					a.Integrity = sri("3.4.0")
				}
				return a, err
			}
			signals := o.Signals
			o.Signals = func(ctx context.Context, eco string, b []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
				out, err := signals(ctx, eco, b)
				for i, row := range b {
					missing := cidelta.AdvisorySignal{Status: cidelta.CoverageMissing, Reason: "offline", Advisories: []cidelta.AdvisoryHit{}}
					if tc.mode == "different name gap" && row.Name == "fix" && row.Version == "1.0.0" {
						out[i].Grype = missing
					}
					if tc.mode == "clean alias" || row.Name != name || row.Version != from && row.Version != to {
						continue
					}
					if row.Version == from {
						switch tc.mode {
						case "missing OSV", "malware and gap":
							out[i].OSV = missing
							continue
						case "missing Grype":
							out[i].OSV.Advisories = []cidelta.AdvisoryHit{}
							out[i].Grype = missing
							continue
						}
					}
					adv := cidelta.AdvisoryHit{ID: "CVE-2026-0001", Severity: "high", Aliases: []string{}}
					if row.Version == to {
						switch tc.mode {
						case "new high", "different name gap":
							adv.ID = "CVE-2026-0002"
						case "malware", "malware and gap":
							adv.Malware = true
						case "same CVE on different package":
							adv.ID = "CVE-2026-1234"
						default:
							adv.ID = "GHSA-test"
							adv.Aliases = []string{"CVE-2026-0001"}
						}
					}
					out[i].OSV.Advisories = []cidelta.AdvisoryHit{adv}
				}
				return out, err
			}
			w := e.write("companions.json", watch)
			obs := e.run("sas collect", "--watch", w)
			e.args["bundle"] = e.write("release.json", e.run("sas sign", "--watch", w, "--input", e.write("obs.json", obs), "--key", e.dir+"/keys/private.pem"))
			d := e.selectCandidates()
			if len(d.Candidates) != 1 || d.Candidates[0].Version != "1.1.0" || d.Candidates[0].Status != tc.want || !slices.Contains(d.Candidates[0].Reasons, tc.reason) {
				t.Fatalf("want %s, got %+v, reasons %v", tc.want, d.Candidates, d.Reasons)
			}
			if tc.reason != "introduced_adverse_advisory" && slices.Contains(d.Candidates[0].Reasons, "introduced_adverse_advisory") {
				t.Fatal("an incomplete comparison cannot prove an introduction", d.Candidates)
			}
			if name == "fix" {
				e.policy["to"] = from
				if other := e.selectCandidates(); len(other.Candidates) != 0 || !slices.Contains(other.Reasons, "no_fix_candidate") {
					t.Fatal("the lock's install alias is not a replacement launcher", other)
				}
			}
		})
	}
}
