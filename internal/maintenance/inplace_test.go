package maintenance

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/relais"
)

func (e *example) deployInPlace(before decision) {
	e.t.Helper()
	e.now = e.now.Add(time.Minute)
	e.args["service"] = e.project("installed", "1.1.0")
	current, err := e.runner.inventory(e.args["service"], "npm")
	if err != nil {
		e.t.Fatal(err)
	}
	e.args["smoke"] = e.write("smoke.json", smoke{SchemaVersion: 1, Outcome: "passed", VerifiedAt: e.now.Format(time.RFC3339), Inventory: current, Predeployment: before.Predeployment})
}

func TestInPlaceUsesAnObservedBaselineAndRechecksLiveBytes(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	before := e.expect(relais.StatusReady)
	e.deployInPlace(before)
	after := e.expect(relais.StatusEffective)
	if after.State != relais.StateClosed || after.Baseline != "retained" || before.BaseSHA256 != after.BaseSHA256 || before.HeadSHA256 != after.HeadSHA256 || *before.Resident != *after.Resident {
		t.Fatal("wrong deployment binding", after)
	}
	e.write("installed/node_modules/fix/index.js", "drift")
	e.expect(relais.StatusIncomplete)
}

func TestInPlaceCannotInventOrReuseAWrongDeployment(t *testing.T) {
	for name, edit := range map[string]func(*example){
		"another project": func(e *example) {
			e.args["project"] = e.project("different", "1.1.0")
			e.args["service"] = e.args["project"]
		},
		"other service":     func(e *example) { e.args["service"] = e.project("different", "1.1.0") },
		"changed candidate": func(e *example) { e.write("candidate.lock", append(mustJSON(t, npmLock("1.1.0")), '\n')) },
		"changed baseline": func(e *example) {
			e.args["baseline"] = e.write("other-inventory", e.run("relais inventory", "--project", e.args["service"], "--ecosystem", "npm"))
		},
		"changed policy": func(e *example) { e.policy["scripts"] = []string{"resident"} },
		"another signer": func(e *example) {
			e.run("sas keygen", "--out", e.dir+"/other-key")
			signed := e.run("sas sign", "--key", e.dir+"/other-key/private.pem", "--watch", e.dir+"/public.json", "--input", e.dir+"/obs.json")
			e.args["bundle"] = e.write("other-bundle", signed)
			e.args["trust"] = e.dir + "/other-key/public.pem"
		},
		"smoke predates measurement": func(e *example) {
			result, err := e.runner.readSmoke(e.args, relais.Policy{To: "1.1.0"})
			if err != nil {
				t.Fatal(err)
			}
			result.VerifiedAt = "2026-12-30T09:59:00Z"
			e.write("smoke.json", result)
		},
		"stale snapshot":  func(e *example) { e.now = e.now.Add(7 * time.Hour) },
		"new local block": func(e *example) { e.runner.Blocked = func(string, string) (bool, error) { return true, nil } },
		"changed cache": func(e *example) {
			files, err := filepath.Glob(e.runner.Host.Roots.Cache + "/relais/*.lock")
			if err != nil || len(files) != 1 {
				t.Fatal(files, err)
			}
			if err := os.WriteFile(files[0], []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
		},
		"evicted cache": func(e *example) { e.runner.Host.Roots.Cache = e.dir + "/empty" },
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			e.args["deployment"] = "in-place"
			e.deployInPlace(e.expect(relais.StatusReady))
			edit(e)
			d := e.plan()
			if d.State != relais.StateOpen || d.Status == relais.StatusReady || d.Status == relais.StatusEffective {
				t.Fatal("failed to hold", d.Status, d.Reasons)
			}
		})
	}
}

func TestInPlaceNeedsThePreDeploymentMeasurement(t *testing.T) {
	e := setup(t)
	e.deployInPlace(e.expect(relais.StatusReady))
	e.args["deployment"] = "in-place"
	e.expect(relais.StatusIncomplete)
}

func TestInPlaceRejectedEventLeavesNoRecord(t *testing.T) {
	e := setup(t)
	e.args["deployment"] = "in-place"
	e.args["policy"] = e.write("policy.json", e.policy)
	e.args["events"] = e.write("events.json", "{}")
	if _, err := e.runner.plan(t.Context(), e.args); err == nil {
		t.Fatal("accepted invalid events")
	}
	delete(e.args, "events")
	if _, err := os.Stat(e.runner.Host.Roots.Cache + "/relais"); !os.IsNotExist(err) {
		t.Fatal("retained a lock for invalid events", err)
	}
	e.deployInPlace(decision{})
	e.expect(relais.StatusIncomplete)
}
