package maintenance

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
)

func TestInPlaceCacheCannotAttestToAnEarlierDeployment(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	e.expect(relais.StatusReady)
	// The correct original bytes are in the cache. Only the service result
	// is trusted here. It contains no measurement from before deployment.
	e.deployInPlace(decision{})
	d := e.expect(relais.StatusIncomplete)
	if d.State != relais.StateOpen || !slices.Contains(d.Reasons, "missing_predeployment_measurement") {
		t.Fatal(d.Reasons)
	}
}

func TestInPlaceRetentionFailureStillExplainsThePlan(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	dir := e.runner.Host.Roots.Cache + "/relais"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	e.policy["scripts"] = []string{"resident"}
	d := e.expect(relais.StatusIncomplete)
	if !slices.Contains(d.Coverage, "baseline_not_retained") || !slices.Contains(d.Reasons, "baseline_not_retained") ||
		d.Predeployment != nil || d.RetainedAt != "" || d.State != relais.StateOpen || d.Prepared.Status != relais.StatusIncomplete || d.Mitigation.Status != relais.MitigationRecommended ||
		len(d.Changes) != 1 || d.Changes[0].Action == relais.ActionProceed || !slices.Equal(d.ScriptReviews, []string{"resident"}) || d.BaseSHA256 == "" || d.Snapshot == "" {
		t.Fatal("lost the assessment or suggested an unverifiable rollout", d)
	}
}

func TestInPlaceReevaluatesTheHostCooldown(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	e.deployInPlace(e.expect(relais.StatusReady))
	e.write("config/run/config.json", `{"install":{"cooldown_security_fix":"enforce","cooldown_days":10}}`)
	d := e.expect(relais.StatusEffective)
	if d.State != relais.StateClosed || d.Timing.CooldownDays != 10 || d.Enforcement != "enforce" || d.Prepared.Status != relais.StatusWaiting ||
		!slices.Contains(d.Effective.Reasons, "deployed_before_not_before") {
		t.Fatal(d)
	}
}

func TestInPlaceProtectsTheOriginalLock(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	first := e.expect(relais.StatusReady)
	cache := e.runner.Host.Roots.Cache + "/relais/"
	original := mustJSON(t, npmLock("1.0.0"))
	if first.Predeployment == nil || first.RetainedAt != first.EvaluatedAt || first.Predeployment.KeyID != first.KeyID ||
		strings.Contains(string(mustJSON(t, first)), `"lock":`) {
		t.Fatal(first.Predeployment)
	}
	e.now = e.now.Add(10 * time.Second)
	e.policy["cooldown_days"] = 12
	second := e.expect(relais.StatusReady)
	if second.Predeployment.Scope == first.Predeployment.Scope {
		t.Fatal("different measurement reused")
	}
	entries, err := os.ReadDir(cache)
	if err != nil || len(entries) != 1 || entries[0].Name() != first.BaseSHA256+".lock" {
		t.Fatal(entries, err)
	}
	path := cache + entries[0].Name()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, original) {
		t.Fatal("backup differs", err)
	}
	e.policy["cooldown_days"] = 3
	e.deployInPlace(second)
	if d := e.expect(relais.StatusEffective); d.Timing.CooldownDays != 12 {
		t.Fatal("weakened original age policy", d.Timing)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	e.expect(relais.StatusIncomplete)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e.write("replacement", original), path); err != nil {
		t.Fatal(err)
	}
	e.expect(relais.StatusIncomplete)
}

func TestInPlaceRecoversUsingASeparateDeploymentLock(t *testing.T) {
	for _, useCache := range []bool{false, true} {
		name := "explicit from start"
		if useCache {
			name = "recover after eviction"
		}
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.args["deployment"] = "in-place"
			backup := e.write("saved.lock", npmLock("1.0.0"))
			if !useCache {
				e.args["baseline-lock"] = backup
			}
			before := e.expect(relais.StatusReady)
			cache := e.runner.Host.Roots.Cache + "/relais"
			if !useCache {
				if _, err := os.Stat(cache); !os.IsNotExist(err) {
					t.Fatal("explicit lock entered the cache", err)
				}
			} else if err := os.Rename(cache, cache+"-evicted"); err != nil {
				t.Fatal(err)
			}
			e.deployInPlace(before)
			e.args["events"] = e.write("events.json", relais.Events{SchemaVersion: 1, BaseSHA256: before.BaseSHA256, Ecosystem: "npm", Name: "fix", From: "1.0.0", Advisory: "CVE-2026-1234", StartedAt: "2026-12-30T09:30:00Z", FirstActionAt: "2026-12-30T09:31:00Z"})
			if useCache {
				d := e.expect(relais.StatusIncomplete)
				if !slices.Contains(d.Reasons, "baseline_lock_unavailable") || d.Measurements.FirstActionSeconds == nil || *d.Measurements.FirstActionSeconds != 60 || d.Measurements.FinalFixSeconds != nil {
					t.Fatal("lost response on cache eviction", d)
				}
			}
			e.args["baseline-lock"] = backup
			e.expect(relais.StatusEffective)
			e.write("saved.lock", npmLock("1.1.0"))
			if d := e.expect(relais.StatusIncomplete); !slices.Contains(d.Reasons, "baseline_lock_mismatch") {
				t.Fatal(d.Reasons)
			}
		})
	}
}

func TestInPlaceBindingCoversTheIndividualMeasurement(t *testing.T) {
	for name, edit := range map[string]func(*beforeDeployment){
		"older format": func(record *beforeDeployment) { record.SchemaVersion-- },
		"invalid time": func(record *beforeDeployment) { record.MeasuredAt = "invalid" },
		"edited time":  func(record *beforeDeployment) { record.MeasuredAt = "2026-12-30T09:59:30Z" },
		"original age": func(record *beforeDeployment) { record.CooldownDays-- },
		"enforcement":  func(record *beforeDeployment) { record.Enforce = true },
		"digest":       func(record *beforeDeployment) { record.Scope = strings.Repeat("a", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.args["deployment"] = "in-place"
			before := e.expect(relais.StatusReady)
			edit(before.Predeployment)
			e.deployInPlace(before)
			e.expect(relais.StatusIncomplete)
		})
	}
}

func TestInPlaceRejectsIncorrectOrUnsafeBackupInputs(t *testing.T) {
	e := setup(t)
	if _, err := e.runner.execute(t.Context(), "relais plan", []string{"--project", e.dir, "--policy", e.write("p", e.policy), "--baseline-lock", e.args["head"]}); err == nil {
		t.Fatal("ignored baseline lock outside in-place mode")
	}
	for _, digest := range []string{"", "..", strings.Repeat("../", 21) + "a", strings.Repeat("g", 64)} {
		if _, err := e.runner.originalLock("", digest); err == nil || err.Error() != "invalid_baseline_digest" {
			t.Fatal("followed a malformed digest", err)
		}
	}
	e.args["deployment"] = "in-place"
	e.args["baseline-lock"] = e.args["head"]
	d := e.expect(relais.StatusIncomplete)
	if !slices.Contains(d.Reasons, "baseline_not_retained") || d.Predeployment != nil {
		t.Fatal("accepted incorrect backup", d)
	}
	delete(e.args, "baseline-lock")
	e.write("cache/relais/"+d.BaseSHA256+".lock", "partial")
	e.expect(relais.StatusIncomplete)
	if got, err := os.ReadFile(e.dir + "/cache/relais/" + d.BaseSHA256 + ".lock"); err != nil || string(got) != "partial" {
		t.Fatal("replaced existing data", err)
	}
}

func TestInPlaceCancellationCannotPublish(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	e.args["policy"] = e.write("policy.json", e.policy)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if d, err := e.runner.plan(ctx, e.args); !errors.Is(err, context.Canceled) || d.Predeployment != nil {
		t.Fatal("lost cancellation", err)
	}
	files, err := os.ReadDir(e.runner.Host.Roots.Cache + "/relais")
	if err != nil && !os.IsNotExist(err) || len(files) != 0 {
		t.Fatal("wrote cancelled measurement", err, files)
	}
}

func TestInPlaceNeedsAnIndependentLockBackup(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	e.args["baseline-lock"] = e.args["project"] + "/package-lock.json"
	d := e.expect(relais.StatusIncomplete)
	if d.Predeployment != nil || !slices.Contains(d.Reasons, "baseline_not_retained") {
		t.Fatal("mistook file to be overwritten for backup", d.Reasons)
	}
}

func TestInPlaceRejectsMalformedInventoryDigests(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	e.deployInPlace(before)
	before.Resident.LockSHA256 = "never-echo-untrusted-scope"
	e.write("deployment.json", before.Resident)
	d := e.expect(relais.StatusIncomplete)
	if !slices.Contains(d.Reasons, "invalid_predeployment_inventory") || strings.Contains(string(mustJSON(t, d)), "never-echo") {
		t.Fatal("copied invalid inventory into the report", d.Reasons)
	}
}
