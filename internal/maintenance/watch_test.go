package maintenance

import (
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/sas"
)

func TestDraftCannotDiscloseAmbiguousPrivatePackages(t *testing.T) {
	e := setup(t)
	e.runner.Origin.Signals = nil
	e.runner.Origin.Lookup = nil
	npm := npmLock("1.1.0")
	npm["packages"].(map[string]any)["node_modules/@hidden/lib"] = map[string]string{
		"version": "1.0.0", "resolved": "https://registry.npmjs.org/@hidden/lib/-/lib-1.0.0.tgz", "integrity": sri("1.0.0"),
	}
	private := map[string]any{"name": "hidden/lib", "version": "1.0.0", "dist": map[string]string{
		"type": "zip", "url": "https://api.github.com/repos/hidden/lib/zipball/" + strings.Repeat("a", 40),
	}}
	composer := map[string]any{"packages": []any{private}, "packages-dev": []any{}}
	e.write("installed/composer.lock", composer)
	head := e.write("candidate.lock", npm)
	for _, args := range [][]string{
		{"--project", e.args["project"], "--ecosystem", "composer"},
		{"--project", e.args["project"], "--ecosystem", "npm", "--head", head},
	} {
		v, err := e.runner.execute(t.Context(), "relais watch", args)
		if err == nil || v != nil || strings.Contains(err.Error(), "hidden") {
			t.Errorf("unconfirmed origin accepted or named in %s draft", args[3])
		}
	}
	d := e.expect(relais.StatusIncomplete)
	if len(d.Missing) != 0 || strings.Contains(string(mustJSON(t, d)), "hidden") {
		t.Error("suggestion exposes an unconfirmed npm name")
	}
	// A trusted list can confirm the exact npm name for a new version.
	known := sas.Watch{SchemaVersion: 1, Platform: runtime.GOOS + "/" + runtime.GOARCH, Ecosystem: "npm", Public: []sas.Target{{Name: "@hidden/lib", Version: "0.9.0"}}}
	knownPath := e.write("public-names.json", known)
	args := []string{"--project", e.args["project"], "--ecosystem", "npm", "--head", head, "--known-public", knownPath}
	out, err := e.runner.execute(t.Context(), "relais watch", args)
	if err != nil {
		t.Fatal(err)
	}
	raw := mustJSON(t, out)
	if !strings.Contains(string(raw), "@hidden/lib") {
		t.Fatal("missing approved name")
	}
	if _, err := sas.ParseWatch(raw); err == nil {
		t.Fatal("a checkout supplied a collector watchlist")
	}
	known.Public[0].Name = "@hidden/sibling"
	e.write("public-names.json", known)
	if _, err = e.runner.execute(t.Context(), "relais watch", args); err == nil {
		t.Fatal("review of a different package covered this scope")
	}
	known.Public[0].Name = "@hidden/lib"
	e.write("public-names.json", known)
	e.runner.Origin.Public = func(eco, name string) bool { return name != "@hidden/lib" }
	if _, err = e.runner.execute(t.Context(), "relais watch", args); err == nil {
		t.Fatal("overrode a registered private scope")
	}
}

func TestLocalRequestListContainsOnlyPublicExactCoordinates(t *testing.T) {
	e := setup(t)
	args := []string{"--project", e.args["project"], "--ecosystem", "npm", "--head", e.args["head"]}
	e.runner.Origin.Lookup = nil
	e.runner.Origin.Signals = nil
	out := e.run("relais watch", args...).(sas.Draft)
	want := []sas.Target{{Name: "fix", Version: "1.0.0"}, {Name: "fix", Version: "1.1.0"}, {Name: "resident", Version: "1.0.0"}}
	raw := mustJSON(t, out)
	_, err := sas.ParseWatch(raw)
	if err == nil || !slices.Equal(out.Requests, want) || strings.Contains(string(raw), "project") {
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
