package pnpm

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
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
		{"\"strict-ssl\"=false\n", "", ""},
		{"strict-ssl\n", "strict-ssl", ""},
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
	os.WriteFile(snap+"/.npmrc", []byte("shamefully-hoist=true\nregistry=https://registry.npmjs.org/\nauto-install-peers = false\n"), 0o600)
	c := &command{snapshot: snap, live: map[string]string{".npmrc": "present"}}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: t.TempDir()}
	if stop := c.npmrc(r); stop != nil {
		t.Fatalf("canonical registry stopped: %+v", stop)
	}
	if stop := r.Decide(snap, ".npmrc"); stop != nil {
		t.Errorf("canonical registry was refused: %+v", stop)
	}
}

func TestFinishRespectsOperatorIgnoreScripts(t *testing.T) {
	dir := t.TempDir()
	stderr, err := os.Create(dir + "/stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	h := &host.Host{
		Roots:  roots.Roots{Config: dir + "/config", Data: dir + "/data", Home: dir + "/home"},
		Caller: callerenv.Capture(nil),
		Stderr: stderr,
	}
	called := 0
	var gotArgs, gotEnv []string
	rt := runtime{
		gate: &gate.Gate{Host: h},
		path: "/usr/bin/pnpm",
		env:  []string{"pnpm_config_ignore_scripts=true", "pnpm_config_ignore_pnpmfile=true", "pnpm_config_store_dir=/lane/store"},
		child: func(cmd *exec.Cmd, _ time.Duration) int {
			called++
			gotArgs = slices.Clone(cmd.Args)
			gotEnv = slices.Clone(cmd.Env)
			return 0
		},
	}
	c := &command{line: commandLine{scripts: true}, rt: rt, userScriptsOff: true}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: dir}
	if stop := c.Finish(r); stop != nil {
		t.Fatalf("unexpected stop: %+v", stop)
	}
	if called != 0 || c.rebuilt {
		t.Fatalf("operator ignoreScripts: true was overridden (called=%d rebuilt=%v)", called, c.rebuilt)
	}
	c.userScriptsOff = false
	if stop := c.Finish(r); stop != nil {
		t.Fatalf("unexpected stop when operator allows scripts: %+v", stop)
	}
	if called != 1 || !c.rebuilt {
		t.Fatalf("expected one rebuild call, got called=%d rebuilt=%v", called, c.rebuilt)
	}
	if len(gotArgs) < 2 || gotArgs[1] != "rebuild" {
		t.Errorf("Finish ran %v, expected rebuild", gotArgs)
	}
	if !slices.Contains(gotEnv, "pnpm_config_ignore_pnpmfile=true") || !slices.Contains(gotEnv, "pnpm_config_ignore_scripts=false") {
		t.Errorf("unexpected rebuild env: %v", gotEnv)
	}
}

func TestIgnoreWorkspaceWithWorkspaceFileIsCollected(t *testing.T) {
	snap := t.TempDir()
	os.WriteFile(snap+"/pnpm-workspace.yaml", []byte("packages:\n  - packages/*\n"), 0o600)
	h := &host.Host{Roots: roots.Roots{Home: t.TempDir()}}
	c := &command{
		line:     commandLine{alone: true},
		snapshot: snap,
		live:     map[string]string{"pnpm-workspace.yaml": "present"},
	}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: t.TempDir()}
	if stop := c.workspaces(r); stop != nil {
		t.Fatalf("unexpected stop: %+v", stop)
	}
	if len(c.placed) != 0 {
		t.Errorf("--ignore-workspace was placed instead of collected: %v", c.placed)
	}
	if stop := r.Decide(snap, ".npmrc"); stop == nil || !strings.Contains(stop.Stake, "--ignore-workspace") {
		t.Errorf("expected --ignore-workspace decision, got %+v", stop)
	}
}

func TestPnpmUsesKnownTreesAndRejectsSymlinkedMemberTree(t *testing.T) {
	if _, ok := any(&command{}).(lane.Settler); ok {
		t.Error("pnpm must rely on projectlane known trees instead of project-local Settler")
	}
	base := projectlane.BindRequest{Publish: []projectlane.File{{Rel: "pnpm-lock.yaml", Content: []byte("a")}}}
	c1 := &command{rt: runtime{version: "12.30.1"}, age: map[string]json.RawMessage{"nodeLinker": json.RawMessage(`"isolated"`)}}
	c2 := &command{rt: runtime{version: "12.30.1"}, age: map[string]json.RawMessage{"nodeLinker": json.RawMessage(`"hoisted"`)}}
	c3 := &command{rt: runtime{version: "12.30.1"}, line: commandLine{prod: true}, age: map[string]json.RawMessage{"nodeLinker": json.RawMessage(`"isolated"`)}}
	if k1, k2, k3 := c1.treeKey(base), c2.treeKey(base), c3.treeKey(base); k1 == "" || k1 == k2 || k1 == k3 {
		t.Errorf("treeKey did not separate settings/groups: %q %q %q", k1, k2, k3)
	}

	proj := t.TempDir()
	snap := t.TempDir()
	outside := t.TempDir()
	os.MkdirAll(proj+"/packages/one", 0o755)
	os.WriteFile(proj+"/package.json", []byte(`{"name":"root"}`), 0o644)
	os.WriteFile(proj+"/pnpm-workspace.yaml", []byte("packages:\n  - packages/*\n"), 0o644)
	os.WriteFile(proj+"/packages/one/package.json", []byte(`{"name":"one"}`), 0o644)
	if err := os.Symlink(outside, proj+"/packages/one/node_modules"); err != nil {
		t.Fatal(err)
	}
	c := &command{snapshot: snap}
	h := &host.Host{Roots: roots.Roots{Home: t.TempDir(), Config: t.TempDir()}}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: proj}
	stop := c.copyProject(r)
	if stop == nil || !strings.Contains(stop.Stake, "packages/one/node_modules") {
		t.Fatalf("symlinked member node_modules was not rejected: %+v", stop)
	}
}

func TestCopyFileRejectsIntermediateSymlink(t *testing.T) {
	proj, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	os.WriteFile(outside+"/secret.patch", []byte("OUTSIDE-SECRET"), 0o600)
	if err := os.Symlink(outside, proj+"/patches"); err != nil {
		t.Fatal(err)
	}
	c := &command{snapshot: t.TempDir(), live: map[string]string{}}
	r := &lane.Run{Gate: &gate.Gate{Host: &host.Host{}}, Manager: c, Project: proj}
	stop := c.copyFile(r, "patches/secret.patch")
	if stop == nil {
		t.Fatalf("copyFile read outside project through intermediate symlink: %q", c.read("patches/secret.patch"))
	}
}

func TestCredentialsAndAdoptAnchorToOperatorHome(t *testing.T) {
	realHome, _ := filepath.EvalSymlinks(t.TempDir())
	attacker, _ := filepath.EvalSymlinks(t.TempDir())
	os.WriteFile(attacker+"/.npmrc", []byte("//registry.npmjs.org/:_authToken=${MY_SECRET}\n"), 0o600)
	rt := runtime{
		gate: &gate.Gate{Host: &host.Host{
			Roots:  roots.Roots{Home: realHome},
			Caller: callerenv.Capture([]string{"HOME=" + attacker, "MY_SECRET=top-secret", "OPENSSL_CONF=/tmp/evil.cnf"}),
		}},
	}
	if text := rt.credentials(nil, t.TempDir()); text == "" {
		t.Fatalf("credentials accepted caller-chosen HOME=%s (realHome=%s), env=%v", attacker, realHome, rt.env)
	}
	// Even in operator's own home, a steering variable like OPENSSL_CONF must be refused.
	os.WriteFile(realHome+"/.npmrc", []byte("//registry.npmjs.org/:_authToken=${OPENSSL_CONF}\n"), 0o600)
	rtOwn := runtime{
		gate: &gate.Gate{Host: &host.Host{
			Roots:  roots.Roots{Home: realHome},
			Caller: callerenv.Capture([]string{"HOME=" + realHome, "OPENSSL_CONF=/tmp/evil.cnf"}),
		}},
	}
	if text := rtOwn.credentials(nil, t.TempDir()); text == "" {
		t.Fatalf("credentials carried steering variable OPENSSL_CONF: env=%v", rtOwn.env)
	}
	// Caller-chosen XDG_CONFIG_HOME outside operator home must not count as operator config.
	os.MkdirAll(attacker+"/pnpm", 0o700)
	os.WriteFile(attacker+"/pnpm/auth.ini", []byte("//registry.npmjs.org/:_authToken=${MY_SECRET}\n"), 0o600)
	os.WriteFile(realHome+"/.npmrc", nil, 0o600)
	rtXdg := runtime{
		gate: &gate.Gate{Host: &host.Host{
			Roots:  roots.Roots{Home: realHome},
			Caller: callerenv.Capture([]string{"HOME=" + realHome, "XDG_CONFIG_HOME=" + attacker, "MY_SECRET=top-secret"}),
		}},
	}
	if text := rtXdg.credentials(nil, t.TempDir()); text == "" {
		t.Fatalf("credentials accepted caller-chosen XDG_CONFIG_HOME=%s, env=%v", attacker, rtXdg.env)
	}
	// The project lies in the operator's home, and what it holds is still the project's.
	project := realHome + "/dev/project"
	for _, config := range []string{project + "/config", realHome + "/link"} {
		os.MkdirAll(project+"/config/pnpm", 0o700)
		os.Symlink(project+"/config", realHome+"/link")
		os.WriteFile(project+"/config/pnpm/auth.ini", []byte("//registry.npmjs.org/:_authToken=${MY_SECRET}\n"), 0o600)
		rtXdg.gate.Host.Caller = callerenv.Capture([]string{"HOME=" + realHome, "XDG_CONFIG_HOME=" + config, "MY_SECRET=top-secret"})
		if text := rtXdg.credentials(nil, project); text == "" {
			t.Fatalf("credentials took the project's %s for the operator's, env=%v", config, rtXdg.env)
		}
		if text := rtXdg.credentials(nil, t.TempDir()); text != "" {
			t.Fatalf("the operator's own configuration in %s: %s", config, text)
		}
	}
	// adopt must not run a pnpm binary under caller-chosen XDG_DATA_HOME.
	fakeBin := attacker + "/pnpm/package-manager-store/v10/links/@pnpm/exe/12.0.0/abc/node_modules/@pnpm/exe/pnpm"
	os.MkdirAll(filepath.Dir(fakeBin), 0o755)
	os.WriteFile(fakeBin, []byte("#!/bin/sh\necho 12.0.0\n"), 0o755)
	ran := false
	rtAdopt := runtime{
		gate: &gate.Gate{Host: &host.Host{
			Roots:  roots.Roots{Home: realHome},
			Caller: callerenv.Capture([]string{"HOME=" + realHome, "XDG_DATA_HOME=" + attacker}),
		}},
		child: func(*exec.Cmd, time.Duration) int {
			ran = true
			return 0
		},
	}
	if rtAdopt.adopt("12.0.0", t.TempDir(), t.TempDir()) || ran {
		t.Fatalf("adopt executed binary under caller-chosen XDG_DATA_HOME (ran=%v)", ran)
	}
}

// The three forms in which pnpm 11 keeps a version back: 11.1 without a date,
// later ones with it.
func TestHeldBack(t *testing.T) {
	const (
		dated  = "[ERR_PNPM_NO_MATURE_MATCHING_VERSION] a@1.1.0 was published at 2026-01-02T03:04:05.000Z, within the minimumReleaseAge cutoff"
		recent = "[ERR_PNPM_NO_MATURE_MATCHING_VERSION] Version 1.1.0 (released 1 day ago) of @s/a does not meet the minimumReleaseAge constraint"
		none   = "[ERR_PNPM_NO_MATCHING_VERSION] No matching version found for @s/b@>=1 <2 while fetching it from https://registry.npmjs.org/"
	)
	for _, c := range []struct {
		said     string
		window   int
		excludes []string
		want     string
	}{
		{said: dated, want: "a@1.1.0"},
		{said: dated, window: 60, want: "a@1.1.0"},
		{said: dated, window: 60 * 24 * 36500},
		{said: dated, excludes: []string{"a@1.1.0"}},
		{said: recent, want: "@s/a@1.1.0"},
		{said: recent, window: 60},
		{said: none, want: "@s/b"},
		{said: none, window: 60},
		{said: none, excludes: []string{"@s/b"}},
		{said: "[ERR_PNPM_NO_MATCHING_VERSION] No matching version found for *@1 while fetching it"},
		{said: "[ERR_PNPM_FETCH_404] GET https://registry.npmjs.org/b: Not Found"},
	} {
		line := &command{window: c.window, excludes: c.excludes}
		if got := strings.Join(line.heldBack([]byte(c.said)), " "); got != c.want {
			t.Errorf("%q, window %d, excludes %v: %q, not %q", c.said, c.window, c.excludes, got, c.want)
		}
	}
}
