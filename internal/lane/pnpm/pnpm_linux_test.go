package pnpm

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/roots"
)

func TestRelocate(t *testing.T) {
	tree := t.TempDir()
	files := map[string]string{".modules.yaml": "store: /lane/store/v11 at /staged", ".bin/tool": "exec /staged/x", ".pnpm/a@1/node_modules/a/node_modules/.bin/b": "/staged", ".pnpm/a@1/node_modules/a/index.js": "/staged"}
	for name, text := range files {
		os.MkdirAll(filepath.Dir(tree+"/"+name), 0o755)
		if err := os.WriteFile(tree+"/"+name, []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("../.pnpm/a@1/node_modules/a/index.js", tree+"/.bin/linked")
	err := relocate(tree, func(raw []byte) []byte { return bytes.ReplaceAll(raw, []byte("/staged"), []byte("/p")) })
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{".modules.yaml": "store: /lane/store/v11 at /p", ".bin/tool": "exec /p/x", ".pnpm/a@1/node_modules/a/node_modules/.bin/b": "/p",
		// The files of a package stay as its archive has them.
		".pnpm/a@1/node_modules/a/index.js": "/staged"} {
		if raw, _ := os.ReadFile(tree + "/" + name); string(raw) != want {
			t.Errorf("%s holds %q", name, raw)
		}
	}
	if info, _ := os.Stat(tree + "/.bin/tool"); info.Mode().Perm()&0o100 == 0 {
		t.Error("a command is no longer executable")
	}
	if target, err := os.Readlink(tree + "/.bin/linked"); err != nil || target == "" {
		t.Error("a linked command is replaced")
	}
}

func TestRestate(t *testing.T) {
	const record = `{"lastValidatedTimestamp":1798140861196368601,"settings":{"minimumReleaseAge":0,"minimumReleaseAgeExclude":["@acme/*"],"minimumReleaseAgeStrict":true,"storeDir":"/s/v11","nodeLinker":"isolated"}}`
	for _, c := range []struct {
		age    map[string]json.RawMessage
		chosen bool
		want   string
	}{
		{nil, false, `{"minimumReleaseAge":1440,"nodeLinker":"isolated"}`},
		{map[string]json.RawMessage{"minimumReleaseAge": json.RawMessage("60"), "minimumReleaseAgeExclude": json.RawMessage(`["x"]`)}, true,
			`{"minimumReleaseAge":60,"minimumReleaseAgeExclude":["x"],"minimumReleaseAgeStrict":true,"nodeLinker":"isolated","storeDir":"/s/v11"}`},
		{map[string]json.RawMessage{"minimumReleaseAge": json.RawMessage("60"), "minimumReleaseAgeStrict": json.RawMessage("false")}, false,
			`{"minimumReleaseAge":60,"minimumReleaseAgeStrict":false,"nodeLinker":"isolated"}`},
	} {
		tree := t.TempDir()
		file := tree + "/.pnpm-workspace-state-v1.json"
		os.WriteFile(file, []byte(record), 0o644)
		if err := (&command{age: c.age, ownStore: c.chosen}).restate(tree, "/s"); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(file)
		var state map[string]json.RawMessage
		var settings bytes.Buffer
		if json.Unmarshal(raw, &state) != nil || json.Compact(&settings, state["settings"]) != nil || settings.String() != c.want || string(state["pnpmfiles"]) != "[]" || string(state["lastValidatedTimestamp"]) != "1798140861196368601" {
			t.Errorf("%s", raw)
		}
	}
	tree := t.TempDir()
	if err := (&command{}).restate(tree, ""); err != nil {
		t.Error("a tree without a record:", err)
	}
	os.WriteFile(tree+"/.pnpm-workspace-state-v1.json", []byte("{"), 0o644)
	if err := (&command{}).restate(tree, ""); err == nil {
		t.Error("a record that is no JSON is taken")
	}
}

// The settings the lane passes come back among those in effect.
func TestLaneDecides(t *testing.T) {
	for _, key := range []string{"ignorePnpmfile", "ignoreScripts", "pmOnFail", "storeDir", "cacheDir", "stateDir", "verifyDepsBeforeRun", "updateNotifier", "sideEffectsCache", "packageImportMethod"} {
		if !laneDecides(key) {
			t.Errorf("%s is refused as somebody else's", key)
		}
	}
	if laneDecides("pnpmfile") || laneDecides("offline") {
		t.Error("a setting the lane does not pass is taken for its own")
	}
}

func TestProjectNpmrcFollowsAllowList(t *testing.T) {
	dir := t.TempDir()
	h := &host.Host{Roots: roots.Roots{Config: dir + "/config", Data: dir + "/data", Home: dir + "/home"}}
	os.MkdirAll(h.Roots.Config, 0o700)
	for _, tc := range []struct {
		line, want, secret string
	}{
		{"cafile=/tmp/attacker-ca.pem\n", "cafile", "/tmp/attacker-ca.pem"},
		{"ca=-----BEGIN-----\n", "ca", "-----BEGIN-----"},
		{"cert=/tmp/c.pem\n", "cert", "/tmp/c.pem"},
		{"key=/tmp/k.pem\n", "key", "/tmp/k.pem"},
		{"strict-ssl=false\n", "strict-ssl", ""},
		{"https-proxy=http://127.0.0.1:9999\n", "https-proxy", "9999"},
		{"//registry.npmjs.org/:_authToken=super-secret-value\n", "//registry.npmjs.org/:_authToken", "super-secret-value"},
		{"//registry.npmjs.org/:_authToken=${MY_TOKEN}\n", "//registry.npmjs.org/:_authToken", "MY_TOKEN"},
	} {
		snap := t.TempDir()
		if err := os.WriteFile(snap+"/.npmrc", []byte(tc.line), 0o600); err != nil {
			t.Fatal(err)
		}
		c := &command{snapshot: snap, live: map[string]string{".npmrc": "present"}}
		r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: t.TempDir()}
		if stop := c.npmrc(r); stop != nil {
			t.Fatalf("%q: unexpected immediate stop: %+v", tc.line, stop)
		}
		stop := r.Decide(snap, ".npmrc")
		if stop == nil {
			t.Errorf("%q was admitted by project .npmrc", tc.line)
			continue
		}
		if !strings.Contains(stop.Stake, tc.want) {
			t.Errorf("%q: refusal %q does not name %q", tc.line, stop.Stake, tc.want)
		}
		if tc.secret != "" && strings.Contains(stop.Stake, tc.secret) {
			t.Errorf("%q: refusal %q leaked value %q", tc.line, stop.Stake, tc.secret)
		}
	}
	snap := t.TempDir()
	os.WriteFile(snap+"/.npmrc", []byte("registry=https://registry.npmjs.org/\n"), 0o600)
	c := &command{snapshot: snap, live: map[string]string{".npmrc": "present"}}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: t.TempDir()}
	if stop := c.npmrc(r); stop != nil {
		t.Fatalf("canonical registry stopped: %+v", stop)
	}
	if stop := r.Decide(snap, ".npmrc"); stop != nil {
		t.Errorf("canonical registry was refused: %+v", stop)
	}
}
