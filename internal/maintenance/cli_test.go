package maintenance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/sas"
)

type example struct {
	t      *testing.T
	runner Runner
	now    time.Time
	dir    string
	policy map[string]any
	args   options
}

func (e *example) write(path string, data any) string {
	e.t.Helper()
	if !filepath.IsAbs(path) {
		path = filepath.Join(e.dir, path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		e.t.Fatal(err)
	}
	var raw []byte
	switch x := data.(type) {
	case string:
		raw = []byte(x)
	case []byte:
		raw = x
	default:
		var err error
		raw, err = json.Marshal(data)
		if err != nil {
			e.t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		e.t.Fatal(err)
	}
	return path
}

func (e *example) run(cmd string, argv ...string) any {
	e.t.Helper()
	out, err := e.runner.execute(e.t.Context(), cmd, argv)
	if err != nil {
		e.t.Fatal(cmd, err)
	}
	return out
}

func (e *example) collect() {
	watch := sas.Watch{SchemaVersion: 1, Ecosystem: "npm", Platform: runtime.GOOS + "/" + runtime.GOARCH, Public: []sas.Target{
		{Name: "tool", Priority: true}, {Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0", DisclosedAt: "2026-12-30T09:30:00Z"},
		{Name: "resident", Version: "1.0.0"}, {Name: "missing", Version: "2.0.0"},
	}}
	w := e.write("public.json", watch)
	obs := e.run("sas collect", "--watch", w).(sas.Snapshot)
	if obs.Results[4].Gap == "" || obs.Results[4].Artifact != nil {
		e.t.Fatal("lost missing release")
	}
	input := e.write("obs.json", obs)
	envelope := e.run("sas sign", "--watch", w, "--input", input, "--key", e.dir+"/keys/private.pem")
	e.args["bundle"] = e.write("signed.json", envelope)
	e.args["trust"] = e.dir + "/keys/public.pem"
	report := e.run("sas verify", "--bundle", e.args["bundle"], "--trust", e.args["trust"]).(sas.Report)
	if report.HostPolicy.CooldownDays != 3 || len(report.Candidates) != 5 || report.Candidates[0].EligibleAt != "2027-01-02T09:45:00Z" {
		e.t.Fatal("bad pre-selection feed")
	}
}

// The fixture controls the clock and external services. All document
// boundaries, signatures, lock parsing and resident inspection are real.
func setup(t *testing.T) *example {
	t.Helper()
	dir := t.TempDir()
	e := &example{t: t, dir: dir, now: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC), args: options{},
		policy: map[string]any{"ecosystem": "npm", "tier": "immediate", "cooldown_days": 7, "name": "fix", "from": "1.0.0", "to": "1.1.0", "advisory": "CVE-2026-1234", "scripts": []string{}, "announced_for": "2026-12-31T12:00:00Z", "disclosed_at": "2026-12-30T09:30:00Z"}}
	e.runner = Runner{
		Host:    &host.Host{Roots: roots.Roots{Home: dir, Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"}},
		Blocked: func(string, string) (bool, error) { return false, nil },
		Origin: sas.Origin{
			Clock:  func() time.Time { return e.now },
			Public: func(string, string) bool { return true },
			Lookup: func(_ context.Context, eco string, r sas.Target, now time.Time) (sas.Artifact, error) {
				if r.Name == "missing" {
					return sas.Artifact{}, os.ErrNotExist
				}
				if r.Version == "" {
					r.Version = "1.1.0"
				}
				at := "2026-01-01T00:00:00Z"
				if r.Version == "1.1.0" {
					at = "2026-12-30T09:45:00Z"
				}
				return sas.Artifact{Ecosystem: eco, Name: r.Name, Version: r.Version, Source: archive(r.Name, r.Version), Integrity: sri(r.Version), SHA256: sas.Digest([]byte(archive(r.Name, r.Version))), PublishedAt: at}, nil
			},
			Signals: func(_ context.Context, _ string, items []cidelta.IdentityReading) ([]cidelta.SignalReadings, error) {
				out := make([]cidelta.SignalReadings, len(items))
				empty := cidelta.AdvisorySignal{Status: cidelta.CoverageComplete, Advisories: []cidelta.AdvisoryHit{}}
				for i, item := range items {
					out[i] = cidelta.SignalReadings{OSV: empty, Grype: empty,
						Socket:    cidelta.SocketSignal{Status: "complete", Finding: "clear", Reasons: []string{}},
						Blocklist: cidelta.BlocklistSignal{Status: "complete", Reasons: []string{}}}
					if item.Version == "1.0.0" {
						id := "CVE-2026-1234"
						if item.Name == "resident" {
							id = "CVE-2026-0001"
						}
						out[i].OSV.Advisories = []cidelta.AdvisoryHit{{ID: id, Severity: "critical", Aliases: []string{}}}
					}
				}
				return out, nil
			},
		},
	}
	e.run("sas keygen", "--out", dir+"/keys")
	e.collect()
	e.args["project"] = e.project("installed", "1.0.0")
	e.args["head"] = e.write("candidate.lock", npmLock("1.1.0"))
	e.args["baseline"] = e.write("deployment.json", e.run("relais inventory", "--project", e.args["project"], "--ecosystem", "npm"))
	return e
}

func archive(name, version string) string {
	return "https://registry.npmjs.org/" + name + "/-/" + name + "-" + version + ".tgz"
}
func sri(version string) string {
	return "sha512-" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(version[:1]+version[2:3], 32)))
}
func npmLock(version string) map[string]any {
	names := map[string]any{"": map[string]any{"name": "project", "dependencies": map[string]string{"fix": version, "resident": "1.0.0"}}}
	for name, v := range map[string]string{"fix": version, "resident": "1.0.0"} {
		names["node_modules/"+name] = map[string]any{"version": v, "resolved": archive(name, v), "integrity": sri(v)}
	}
	return map[string]any{"name": "project", "lockfileVersion": 3, "packages": names}
}
func (e *example) project(dir, version string) string {
	e.write(dir+"/package-lock.json", npmLock(version))
	for name, v := range map[string]string{"fix": version, "resident": "1.0.0"} {
		e.write(dir+"/node_modules/"+name+"/package.json", map[string]string{"name": name, "version": v})
		e.write(dir+"/node_modules/"+name+"/index.js", "// installed bytes")
	}
	return e.dir + "/" + dir
}
func (e *example) plan() decision {
	e.t.Helper()
	e.args["policy"] = e.write("policy.json", e.policy)
	var argv []string
	for k, v := range e.args {
		argv = append(argv, "--"+k, v)
	}
	return e.run("relais plan", argv...).(decision)
}
func (e *example) expect(want string) decision {
	e.t.Helper()
	d := e.plan()
	if d.Status != want || d.Authority != "none" || d.Prompts != 0 {
		e.t.Fatalf("want %s, got %+v", want, d)
	}
	return d
}

func TestFromPublicObservationToVerifiedService(t *testing.T) {
	e := setup(t)
	d := e.expect(relais.StatusReady)
	if d.Timing.Phase != relais.PhaseRespond || d.State != "open" || d.Exception.Status != "eligible" || len(d.Changes) != 1 || d.Changes[0].WaitSeconds == nil || *d.Changes[0].WaitSeconds <= 0 {
		t.Fatal("fix or clock lost", d)
	}
	e.policy["scripts"] = []string{"resident"}
	d = e.expect(relais.StatusNeedsReview)
	if d.Mitigation.Status != "recommended" || len(d.ScriptReviews) != 1 {
		t.Fatal("no review of repeated execution", d)
	}
	e.policy["scripts"] = []string{}
	e.args["service"] = e.project("deployed", "1.1.0")
	inventory, err := e.runner.inventory(e.args["service"], "npm")
	if err != nil {
		t.Fatal(err)
	}
	e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: "2026-12-30T09:55:00Z", Inventory: inventory})
	d = e.expect(relais.StatusEffective)
	if d.State != "closed" {
		t.Fatal("verified service did not close the response")
	}
	e.write("deployed/node_modules/fix/index.js", "// drift")
	d = e.expect(relais.StatusIncomplete)
	if d.State != "open" || d.Mitigation.Status != "recommended" {
		t.Fatal("drift did not reopen response")
	}
}

func TestLocalPolicyAndIndependentResponseClocks(t *testing.T) {
	e := setup(t)
	delete(e.policy, "disclosed_at")
	d := e.expect(relais.StatusPreparing)
	if d.Timing.Phase != relais.PhasePrepare {
		t.Fatal("advance notice was treated as disclosure")
	}
	e.policy["announced_for"] = "2026-12-30T08:00:00Z"
	e.expect(relais.StatusPreparing)
	e.policy["disclosed_at"] = "2026-12-30T09:30:00Z"
	e.write("config/run/config.json", `{"install":{"cooldown_security_fix":"enforce","cooldown_days":10}}`)
	d = e.expect(relais.StatusWaiting)
	if d.Timing.CooldownDays != 10 || d.Exception.Status == "eligible" || d.Mitigation.Status != "recommended" {
		t.Fatal("host policy lost", d)
	}
	e.write("config/run/config.json", `{}`)
	e.policy["tier"] = "emergency"
	delete(e.policy, "disclosed_at")
	delete(e.policy, "announced_for")
	e.policy["exposure_at"] = "2026-12-30T08:00:00Z"
	d = e.expect(relais.StatusReady)
	if d.Timing.Deadline == nil || *d.Timing.Deadline != "2027-01-02T08:00:00Z" {
		t.Fatal("72h clock moved")
	}
	delete(e.policy, "to")
	delete(e.args, "head")
	d = e.expect(relais.StatusUnavailable)
	if d.Mitigation.Status != "recommended" {
		t.Fatal("missing fix without mitigation")
	}
}

func TestMeasureTrustedResponseWhileWaitingForTheFix(t *testing.T) {
	e := setup(t)
	d := e.expect(relais.StatusReady)
	events := relais.Events{SchemaVersion: 1, BaseSHA256: d.BaseSHA256, Ecosystem: "npm", Name: "fix", From: "1.0.0", Advisory: "CVE-2026-1234",
		StartedAt: "2026-12-30T09:30:00Z", FirstActionAt: "2026-12-30T09:31:00Z", MitigationVerifiedAt: "2026-12-30T09:37:00Z",
		MitigationEvidenceSHA256: sas.Digest([]byte("passed"))}
	e.args["events"] = e.write("events.json", events)
	e.args["mitigation"] = e.write("mitigation.log", "passed")
	delete(e.args, "bundle")
	delete(e.args, "trust")
	d = e.expect(relais.StatusIncomplete)
	m := d.Measurements
	if m.FirstActionSeconds == nil || *m.FirstActionSeconds != 60 || m.FirstProtectionSeconds == nil || *m.FirstProtectionSeconds != 420 ||
		m.FinalFixSeconds != nil || m.ProtectionObjective != nil || d.State != "open" {
		t.Fatal("wrong timeline", m)
	}
	e.write("mitigation.log", "different")
	if _, err := e.runner.plan(t.Context(), e.args); err == nil {
		t.Fatal("counted an unverified mitigation")
	}
	e.write("mitigation.log", "passed")
	events.BaseSHA256 = strings.Repeat("a", 64)
	e.write("events.json", events)
	if _, err := e.runner.plan(t.Context(), e.args); err == nil {
		t.Fatal("accepted a different incident")
	}
}

func TestExistingAndMissingEvidence(t *testing.T) {
	for why, change := range map[string]func(*example){
		"local drift":  func(e *example) { e.write("installed/node_modules/resident/index.js", "// different") },
		"no inventory": func(e *example) { delete(e.args, "baseline") },
		"missing Sas":  func(e *example) { delete(e.args, "bundle"); delete(e.args, "trust") },
		"expired":      func(e *example) { e.now = e.now.Add(sas.Lifetime) },
		"wrong digest": func(e *example) {
			e.write("candidate.lock", strings.Replace(string(mustJSON(t, npmLock("1.1.0"))), sri("1.1.0"), sri("1.0.0"), 1))
		},
		"predates disclosure": func(e *example) { e.now = e.now.Add(time.Minute); e.policy["disclosed_at"] = "2026-12-30T10:00:01Z" },
	} {
		t.Run(why, func(t *testing.T) {
			e := setup(t)
			change(e)
			d := e.expect(relais.StatusIncomplete)
			if d.Mitigation.Status != relais.MitigationRecommended || d.State != "open" || len(d.Coverage) == 0 {
				t.Fatal("lost mitigation or gap", d)
			}
		})
	}
	e := setup(t)
	e.runner.Blocked = func(_, name string) (bool, error) { return name == "resident", nil }
	e.expect(relais.StatusBlocked)
}

func mustJSON(t *testing.T, obj any) []byte {
	t.Helper()
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNoImplicitInputs(t *testing.T) {
	e := setup(t)
	for _, arg := range [][]string{{}, {"--watch", "a", "--watch", "b"}, {"--unexpected", "secret"}, {"--watch", "--now"}} {
		if _, err := e.runner.execute(t.Context(), "sas collect", arg); err == nil {
			t.Fatal("accepted", arg)
		}
	}
	for _, k := range []string{"scripts", "verified_at", "observed_version"} {
		t.Run(k, func(t *testing.T) {
			e := setup(t)
			if k == "scripts" {
				delete(e.policy, k)
			} else {
				e.policy[k] = "forged"
			}
			if _, err := e.runner.responsePolicy(e.write("bad.json", e.policy), true); err == nil {
				t.Fatal(fmt.Sprintf("accepted %s", k))
			}
		})
	}
}
