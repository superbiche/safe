package maintenance

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func TestLocalRequestListContainsOnlyPublicExactCoordinates(t *testing.T) {
	e := setup(t)
	args := []string{"--project", e.args["project"], "--ecosystem", "npm", "--head", e.args["head"]}
	e.runner.Origin.Lookup = nil
	e.runner.Origin.Signals = nil
	out := e.run("relais watch", args...).(sas.Watch)
	want := []sas.Target{{Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0"}, {Name: "resident", Version: "1.0.0"}}
	raw := mustJSON(t, out)
	parsed, err := sas.ParseWatch(raw)
	if err != nil || !slices.Equal(parsed.Public, want) || strings.Contains(string(raw), "project") {
		t.Fatal(string(raw), err)
	}
	// A malicious candidate cannot cause a public request for a protected name,
	// a private mirror, a different archive or even a truncated public subset.
	for label, modify := range map[string]func(){
		"private namespace": func() { e.runner.Origin.Public = func(eco, name string) bool { return name != "resident" } },
		"private mirror": func() {
			e.write("candidate.lock", strings.ReplaceAll(string(mustJSON(t, npmLock("1.1.0"))), "registry.npmjs.org", "secret.invalid"))
		},
		"wrong tarball": func() {
			e.write("candidate.lock", strings.ReplaceAll(string(mustJSON(t, npmLock("1.1.0"))), "fix-1.1.0.tgz", "secret-1.1.0.tgz"))
		},
		"conflicting digest": func() {
			e.write("candidate.lock", strings.ReplaceAll(string(mustJSON(t, npmLock("1.1.0"))), sri("1.0.0"), sri("9.0.0")))
		},
	} {
		e.runner.Origin.Public = func(string, string) bool { return true }
		e.write("candidate.lock", npmLock("1.1.0"))
		modify()
		v, err := e.runner.execute(t.Context(), "relais watch", args)
		if err == nil || v != nil || strings.Contains(err.Error(), "resident") || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v %v", label, v, err)
		}
	}
}

func TestMissingPublicObservationsAreActionable(t *testing.T) {
	e := setup(t)
	e.write("candidate.lock", npmLock("1.2.0"))
	e.policy["to"] = "1.2.0"
	d := e.expect(relais.StatusIncomplete)
	var got struct {
		Missing []sas.Target `json:"missing_observations"`
	}
	if err := json.Unmarshal(mustJSON(t, d), &got); err != nil || !slices.Equal(got.Missing, []sas.Target{{Name: "fix", Version: "1.2.0"}}) {
		t.Fatal(got, err, d.Reasons)
	}
	extra := npmLock("1.2.0")
	extra["packages"].(map[string]any)["node_modules/private-copy"] = map[string]string{
		"version": "2.0.0", "resolved": archive("private-copy", "2.0.0"), "integrity": sri("2.0.0"),
	}
	e.write("candidate.lock", extra)
	e.runner.Origin.Public = func(eco, name string) bool { return name != "private-copy" }
	d = e.expect(relais.StatusIncomplete)
	if !slices.Contains(d.Reasons, "missing_artifact_observation") || len(d.Missing) != 0 || strings.Contains(string(mustJSON(t, d)), "private-copy") {
		t.Fatal("named a protected package in a watch suggestion")
	}
}
