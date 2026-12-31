package maintenance

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

type composerFixture struct {
	*example
	archive map[string]sas.Artifact
	args    []string
}

// A real signed distribution and its installation share a project with an
// unobserved path package. Every candidate byte comes from this test.
func composerCase(t *testing.T) *composerFixture {
	return composerProject(t, false)
}

func composerProject(t *testing.T, withPeer bool) *composerFixture {
	t.Helper()
	e := setup(t)
	c := &composerFixture{example: e, archive: map[string]sas.Artifact{}}
	watch := sas.Watch{SchemaVersion: 1, Platform: runtime.GOOS + "/" + runtime.GOARCH, Ecosystem: "composer"}
	archive := func(project, name, version string) map[string]any {
		t.Helper()
		var buf bytes.Buffer
		writer := zip.NewWriter(&buf)
		for _, file := range []string{"composer.json", "src/lib.php"} {
			f, err := writer.Create("acme-lib/" + file)
			if err != nil {
				t.Fatal(err)
			}
			data := []byte(version)
			if file == "composer.json" {
				data = []byte(`{"name":"` + name + `"}`)
			}
			if _, err := f.Write(data); err != nil {
				t.Fatal(err)
			}
			e.write(project+"/vendor/"+name+"/"+file, data)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		ref := strings.Repeat(version[2:3], 40)
		digest := sha1.Sum(buf.Bytes())
		release := sas.Artifact{Ecosystem: "composer", Name: name, Version: version,
			PublishedAt: "2026-12-30T09:45:00Z", Source: "https://api.github.com/repos/" + name + "/zipball/" + ref,
			Integrity: "shasum:" + hex.EncodeToString(digest[:]), SHA256: sas.Digest(buf.Bytes())}
		c.archive[version] = release
		e.write("archives/"+release.SHA256+".zip", buf.Bytes())
		watch.Public = append(watch.Public, sas.Target{Name: release.Name, Version: version})
		return map[string]any{"name": release.Name, "version": version, "dist": map[string]string{
			"type": "zip", "url": release.Source, "reference": ref, "shasum": ""}}
	}
	for _, version := range []string{"1.0.0", "1.1.0", "1.2.0"} {
		packageRow := archive(version, "acme/lib", version)
		rows := []any{packageRow, map[string]any{"name": "local/example", "version": "dev-main", "dist": map[string]string{"type": "path", "url": "../example"}}}
		dev := []any{}
		var peer map[string]any
		if withPeer && version == "1.0.0" {
			peer = archive(version, "acme/peer", "1.3.0")
			dev = append(dev, peer)
		}
		e.write(version+"/composer.lock", map[string]any{"packages": rows, "packages-dev": dev})
		packageRow["install-path"], packageRow["installation-source"] = "../acme/lib", "dist"
		if peer != nil {
			peer["install-path"], peer["installation-source"] = "../acme/peer", "dist"
			rows = append(rows, peer)
		}
		e.write(version+"/vendor/composer/installed.json", map[string]any{"packages": rows})
	}
	e.runner.Origin.Lookup = func(_ context.Context, _ string, r sas.Target, _ time.Time) (sas.Artifact, error) {
		return c.archive[r.Version], nil
	}
	e.runner.Origin.Packagist = func(_ context.Context, names []string) ([]byte, error) {
		want := []string{"acme/lib"}
		if withPeer {
			want = append(want, "acme/peer")
		}
		if !slices.Equal(names, want) {
			t.Fatal(names)
		}
		other := ""
		if withPeer {
			other = `"acme/peer":[],`
		}
		return []byte(`{"advisories":{` + other + `"acme/lib":[
			{"advisoryId":"PKSA-demo-test-case","packageName":"acme/lib","affectedVersions":"<1.2.0","severity":"high","sources":[{"name":"GitHubRepository","remoteId":"GHSA-demo-test-case"}]},
			{"advisoryId":"PKSA-other","packageName":"acme/lib","affectedVersions":"<2.0.0","severity":"medium","sources":[]}
		]}}`), nil
	}
	// The separate scanners know nothing about the incident.
	signals := e.runner.Origin.Signals
	e.runner.Origin.Signals = func(ctx context.Context, eco string, rows []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
		out, err := signals(ctx, eco, rows)
		for i := range out {
			out[i].OSV.Advisories = []cidelta.AdvisoryHit{}
		}
		return out, err
	}
	w := e.write("composer-watch.json", watch)
	snapshot := e.run("sas collect", "--watch", w)
	signed := e.run("sas sign", "--watch", w, "--input", e.write("composer-observation.json", snapshot), "--key", e.dir+"/keys/private.pem")
	e.policy["ecosystem"], e.policy["name"], e.policy["advisory"] = "composer", "acme/lib", "GHSA-demo-test-case"
	delete(e.policy, "to")
	c.args = []string{"--project", e.dir + "/1.0.0", "--archives", e.dir + "/archives", "--bundle", e.write("composer-signed.json", signed), "--trust", e.dir + "/keys/public.pem"}
	return c
}

func (c *composerFixture) compare(extra ...string) composerComparison {
	c.t.Helper()
	args := append(slices.Clone(c.args), "--policy", c.write("response.json", c.policy))
	out := c.run("relais compare", append(args, extra...)...).(composerComparison)
	if out.Authority != "none" || out.Mode != "observer" || out.State != "open" || out.Prompts != 0 || len(out.Exception.Covers) != 0 ||
		(out.Status != relais.StatusIncomplete && out.Status != relais.StatusBlocked) {
		c.t.Fatal("partial comparison conferred authority", out)
	}
	return out
}

func TestComposerComparisonBeforeAndAfterResolution(t *testing.T) {
	c := composerCase(t)
	out := c.compare()
	if out.PackageExposure != "affected" || out.Mitigation.Status != relais.MitigationRecommended || out.HeadSHA256 != "" ||
		len(out.Installed) != 1 || out.Installed[0].Files != 2 || !out.Installed[0].Complete || out.Installed[0].Change != nil ||
		len(out.Candidates) != 2 || out.Candidates[0].Status != relais.StatusUnavailable ||
		!slices.Contains(out.Candidates[0].Reasons, "candidate_still_affected") || out.Candidates[1].Status != relais.NeedsDelta ||
		!out.Candidates[1].BeforeCooldown || out.Candidates[1].NormalAgeAt != "2027-01-06T09:45:00Z" {
		t.Fatal(out)
	}
	c.policy["scripts"] = []string{"acme/lib", "local/example"}
	c.policy["to"] = "1.2.0"
	head := c.dir + "/1.2.0/composer.lock"
	full := c.compare("--head", head)
	if full.Snapshot != out.Snapshot || full.KeyID != out.KeyID || full.Locked != [2]int{2, 2} || full.Uncovered != [2]int{1, 1} ||
		full.HeadSHA256 == "" || full.HeadSHA256 == full.BaseSHA256 || !slices.Contains(full.Coverage, "partial_graph_scope") ||
		len(full.Changes) != 1 || len(full.ScriptReviews) != 2 || full.Changes[0].ScriptReview != relais.ScriptReviewRequired ||
		len(full.Installed) != 1 || full.Installed[0].Change == nil || !slices.Equal(full.Installed[0].Change.Fixed, []string{"PKSA-demo-test-case"}) ||
		!slices.Equal(full.Installed[0].Change.Remaining, []string{"PKSA-other"}) || len(full.Installed[0].Change.Introduced) != 0 {
		t.Fatal(full)
	}
	c.args[1] = c.dir + "/1.2.0"
	after := c.compare()
	if after.PackageExposure != "not_affected" || after.Mitigation.Status != relais.MitigationRecommended || after.Snapshot != out.Snapshot ||
		after.BaseSHA256 != full.HeadSHA256 || len(after.Candidates) != 0 || !slices.Contains(after.Coverage, "target_not_installed") {
		t.Fatal("package result cleared whole deployment", after)
	}
	c.policy["advisory"] = "GHSA-unknown"
	if got := c.compare(); got.PackageExposure != "unverified" {
		t.Fatal(got)
	}
}

func TestComposerComparisonBlockSurvivesGaps(t *testing.T) {
	for _, block := range []string{"acme/lib", "local/example"} {
		for _, damage := range []string{"file", "inventory", "archive", "path"} {
			t.Run(block+"/"+damage, func(t *testing.T) {
				c := composerCase(t)
				c.runner.Blocked = func(_, name string) (bool, error) { return name == block, nil }
				switch damage {
				case "file":
					c.write("1.0.0/vendor/acme/lib/src/lib.php", "changed")
				case "inventory":
					c.write("1.0.0/vendor/composer/installed.json", "null")
				case "archive":
					c.write("archives/"+c.archive["1.0.0"].SHA256+".zip", "different")
				case "path":
					path := "1.0.0/composer.lock"
					raw, err := os.ReadFile(c.dir + "/" + path)
					if err != nil {
						t.Fatal(err)
					}
					c.write(path, bytes.Replace(raw, []byte(`"type":"zip"`), []byte(`"type":"path"`), 1))
				}
				got := c.compare()
				if got.Status != relais.StatusBlocked || !slices.Contains(got.Reasons, "blocklist_match_in_evidence") ||
					got.PackageExposure != "unverified" || len(got.Candidates) != 0 || len(got.Coverage) == 0 {
					t.Fatal(got.Status, got.Reasons, got.Coverage)
				}
				if damage == "path" && !slices.Contains(got.Coverage, "unsupported_composer_path_source") {
					t.Fatal(got.Coverage)
				}
			})
		}
	}
}

func TestComposerComparisonBlocksBeforeBinding(t *testing.T) {
	for _, block := range []string{"acme/lib", "local/example"} {
		for _, gap := range []string{"unavailable_archive_directory", "candidate_lock_unavailable", "installed_lock_unavailable", "missing_sas_observation", "unverified_or_expired_sas_observation", "recheck_after_disclosure"} {
			t.Run(block+"/"+gap, func(t *testing.T) {
				c := composerCase(t)
				c.runner.Blocked = func(_, name string) (bool, error) { return name == block, nil }
				head := c.dir + "/1.2.0/composer.lock"
				switch gap {
				case "unavailable_archive_directory":
					c.args[3] = c.dir + "/absent"
				case "candidate_lock_unavailable":
					head = c.dir + "/absent"
				case "installed_lock_unavailable":
					c.args[1] = c.dir + "/absent"
				case "missing_sas_observation":
					c.args = c.args[:4]
				case "unverified_or_expired_sas_observation":
					c.now = c.now.Add(7 * time.Hour)
				case "recheck_after_disclosure":
					c.now = c.now.Add(time.Second)
					c.policy["disclosed_at"] = c.now.UTC().Format(time.RFC3339)
				}
				got := c.compare("--head", head)
				if got.Status != relais.StatusBlocked || !slices.Contains(got.Reasons, "blocklist_match_in_evidence") ||
					!slices.Contains(got.Coverage, gap) || len(got.Candidates)+len(got.Installed) != 0 ||
					got.PackageExposure != "unverified" {
					t.Fatal(got.Status, got.Reasons, got.Coverage, got.PackageExposure)
				}
				c.runner.Blocked = func(_, name string) (bool, error) { return name == "absent/lib", nil }
				if other := c.compare("--head", head); other.Status != relais.StatusIncomplete ||
					!slices.Contains(other.Coverage, gap) || other.PackageExposure != "unverified" {
					t.Fatal("gave credit or invented a block", other.Status, other.Coverage)
				}
			})
		}
	}
}

func TestComposerComparisonIndependentTargets(t *testing.T) {
	c := composerProject(t, true)
	if full := c.compare(); len(full.Installed) != 2 || full.PackageExposure != "affected" || len(full.Unmeasured) != 0 {
		t.Fatal(full.Coverage, full.Installed)
	}
	path := "1.0.0/vendor/composer/installed.json"
	raw, err := os.ReadFile(c.dir + "/" + path)
	if err != nil {
		t.Fatal(err)
	}
	var record struct {
		Packages []json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		t.Fatal(err)
	}
	check := func(reason string) {
		t.Helper()
		got := c.compare()
		if got.PackageExposure != "affected" || len(got.Installed) != 1 || got.Installed[0].Name != "acme/lib" ||
			len(got.Candidates) != 2 || !slices.Contains(got.Coverage, reason) ||
			!slices.Equal(got.Unmeasured, []composerGap{{"acme/peer", "1.3.0", reason}}) {
			t.Fatal(got.PackageExposure, got.Installed, got.Unmeasured, got.Coverage)
		}
	}
	// A production installation may lack the development-only target.
	c.write(path, map[string]any{"packages": record.Packages[:2]})
	check("installed_inventory_mismatch")
	c.write(path, bytes.Replace(raw, []byte("../acme/peer"), []byte("../custom/place"), 1))
	check("composer_archive_mismatch")
	c.write(path, map[string]any{"packages": append(record.Packages, record.Packages[2])})
	if got := c.compare(); len(got.Installed) != 0 || got.PackageExposure != "unverified" ||
		!slices.Contains(got.Coverage, "ambiguous_composer_inventory") {
		t.Fatal(got.Coverage, got.Installed)
	}
	c.write(path, raw)
	c.write("1.0.0/vendor/acme/peer/src/lib.php", "patched")
	check("installed_archive_files_unverified")
	c.policy["name"], c.policy["from"] = "acme/peer", "1.3.0"
	if got := c.compare(); len(got.Installed) != 1 || got.PackageExposure != "unverified" || len(got.Candidates) != 0 ||
		got.Mitigation.Status != relais.MitigationRecommended {
		t.Fatal(got.PackageExposure, got.Candidates, got.Mitigation)
	}
}

func TestComposerComparisonGaps(t *testing.T) {
	for name, tc := range map[string]struct {
		reason string
		edit   func(*composerFixture)
	}{
		"changed":   {"installed_archive_files_unverified", func(c *composerFixture) { c.write("1.0.0/vendor/acme/lib/src/lib.php", "modified") }},
		"extra":     {"installed_archive_files_unverified", func(c *composerFixture) { c.write("1.0.0/vendor/acme/lib/extra", "") }},
		"inventory": {"installed_inventory_mismatch", func(c *composerFixture) { c.write("1.0.0/vendor/composer/installed.json", `{"packages":[]}`) }},
		"symlink": {"installed_inventory_unavailable", func(c *composerFixture) {
			dir := c.dir + "/1.0.0/vendor"
			if err := os.Rename(dir+"/composer", dir+"/actual"); err != nil {
				c.t.Fatal(err)
			}
			if err := os.Symlink("actual", dir+"/composer"); err != nil {
				c.t.Fatal(err)
			}
		}},
		"source": {"unmeasured_source_install", func(c *composerFixture) {
			path := "1.0.0/vendor/composer/installed.json"
			data, err := os.ReadFile(c.dir + "/" + path)
			if err != nil {
				c.t.Fatal(err)
			}
			c.write(path, bytes.Replace(data, []byte(`"installation-source":"dist"`), []byte(`"installation-source":"source"`), 1))
		}},
		"head bytes": {"unverified_staged_archive", func(c *composerFixture) { c.write("archives/"+c.archive["1.2.0"].SHA256+".zip", "different") }},
		"bundle":     {"unverified_or_expired_sas_observation", func(c *composerFixture) { c.write("composer-signed.json", "{}") }},
		"expired":    {"unverified_or_expired_sas_observation", func(c *composerFixture) { c.now = c.now.Add(7 * time.Hour) }},
		"no trust":   {"missing_sas_observation", func(c *composerFixture) { c.args = c.args[:4] }},
	} {
		t.Run(name, func(t *testing.T) {
			c := composerCase(t)
			tc.edit(c)
			got := c.compare("--head", c.dir+"/1.2.0/composer.lock")
			if !slices.Contains(got.Coverage, tc.reason) || len(got.Candidates) > 0 || len(got.Installed) > 0 ||
				got.PackageExposure != "unverified" || got.Mitigation.Status != relais.MitigationRecommended {
				t.Fatal(got)
			}
			if name == "source" && !slices.Equal(got.SourceInstalls, []string{"acme/lib"}) {
				t.Fatal(got)
			}
		})
	}
}

func TestComposerComparisonScopeAndClock(t *testing.T) {
	c := composerCase(t)
	head := c.dir + "/1.2.0/composer.lock"
	c.policy["to"] = "1.2.0"
	c.policy["tier"], c.policy["exposure_at"] = "emergency", "2026-12-30T09:30:00Z"
	delete(c.policy, "announced_for")
	delete(c.policy, "disclosed_at")
	first := c.compare("--head", head)
	proof := []byte("trusted independent mitigation record")
	two, one := 2, 1
	events := relais.Events{SchemaVersion: 1, BaseSHA256: first.BaseSHA256, Ecosystem: "composer", Name: "acme/lib",
		From: "1.0.0", Advisory: "GHSA-demo-test-case", StartedAt: "2026-12-30T09:30:00Z",
		FirstActionAt: "2026-12-30T09:32:00Z", MitigationVerifiedAt: "2026-12-30T09:40:00Z",
		MitigationEvidenceSHA256: sas.Digest(proof), OperatorPrompts: &two, RepeatedDecisions: &one}
	path := c.write("comparison-events.json", events)
	file := c.write("verified.txt", proof)
	result := c.compare("--head", head, "--events", path, "--mitigation", file)
	m := result.Measurements
	if m.FirstActionSeconds == nil || *m.FirstActionSeconds != 120 || m.FirstProtectionSeconds == nil || *m.FirstProtectionSeconds != 600 ||
		m.FinalFixSeconds != nil || m.ProtectionObjective == nil || m.ProtectionObjective.Status != relais.ObjectiveMet ||
		m.RepeatedDecisions == nil || *m.RepeatedDecisions != 1 || m.OperatorPrompts == nil || *m.OperatorPrompts != 2 {
		t.Fatal(m)
	}
	c.write("verified.txt", "unrelated")
	reject := func(extra ...string) {
		t.Helper()
		args := append(slices.Clone(c.args), "--policy", c.write("response.json", c.policy))
		if _, err := c.runner.execute(t.Context(), "relais compare", append(args, extra...)); err == nil {
			t.Fatal("accepted inconsistent arguments", extra)
		}
	}
	reject("--events", path, "--mitigation", file)
	reject("--events", path)
	reject("--mitigation", file)
	c.write("verified.txt", proof)
	events.BaseSHA256 = strings.Repeat("a", 64)
	reject("--events", c.write("unrelated.json", events), "--mitigation", file)
	reject("--service", c.dir+"/1.2.0")
	reject("--baseline", c.dir+"/deployment.json")
	delete(c.policy, "scripts")
	reject("--head", head)
	c.policy["verified_at"] = "2026-12-30T09:45:00Z"
	reject()
	c.policy = map[string]any{"ecosystem": "composer", "tier": "routine", "cooldown_days": 7, "scripts": []string{}}
	reject()
	c.runner.Blocked = func(_, name string) (bool, error) { return name == "local/example", nil }
	blocked := c.compare("--head", head)
	if blocked.Status != relais.StatusBlocked || !slices.Contains(blocked.Reasons, "blocklist_match_in_evidence") ||
		blocked.PackageExposure != "not_applicable" || len(blocked.Candidates) != 0 {
		t.Fatal("dropped local block outside public watch", blocked)
	}
}

func TestComposerComparisonUnrelatedAgeAndScriptPlan(t *testing.T) {
	c := composerCase(t)
	// A lock cannot borrow an exception for a different version.
	c.policy["to"] = "1.2.0"
	c.policy["scripts"] = []string{"acme/lib"}
	result := c.compare("--head", c.dir+"/1.1.0/composer.lock")
	if !slices.Contains(result.Coverage, "target_not_in_deployment") || len(result.Changes) != 1 ||
		result.Changes[0].Role == "target" || result.Changes[0].ScriptReview != relais.ScriptReviewRequired {
		t.Fatal(result)
	}
	c.policy["tier"] = "routine"
	delete(c.policy, "disclosed_at")
	delete(c.policy, "announced_for")
	if got := c.compare(); len(got.Candidates) != 1 || got.Candidates[0].Status != relais.StatusWaiting {
		t.Fatal("age rule lost on preselection", got)
	}
	path := c.dir + "/archives/" + c.archive["1.2.0"].SHA256 + ".zip"
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := c.compare(); len(got.Candidates) != 0 || !slices.Contains(got.Coverage, "unverified_staged_candidate") || got.PackageExposure != "affected" {
		t.Fatal("unstaged candidate offered or exposure lost", got)
	}
}
