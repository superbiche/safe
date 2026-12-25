//go:build linux

package yarn

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/roots"
)

func put(t *testing.T, path, text string, mode os.FileMode) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAVariableOfYarnNamesItsSetting(t *testing.T) {
	for name, want := range map[string]string{"YARN_NODE_LINKER": "nodeLinker", "yarn_enable_scripts": "enableScripts", "YARN_NPM_MINIMAL_AGE_GATE": "npmMinimalAgeGate",
		"PATH": "", "YARNX": ""} {
		if got := settingOf(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	for _, name := range slices.Concat(kept, owned, choosing) {
		if got := settingOf(variableOf(name)); got != name {
			t.Errorf("%s comes back as %s", name, got)
		}
	}
}

func TestTheReleaseIsYarnsOwnFile(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	outside, _ := filepath.EvalSymlinks(t.TempDir())
	env := callerenv.Capture([]string{"HOME=" + dir})
	release := put(t, dir+"/yarn/bin/yarn.js", "", 0o644)
	launcher := put(t, dir+"/yarn/bin/yarn", "#!/bin/sh\nexec node \"$(dirname \"$0\")/yarn.js\" \"$@\"\n", 0o755)
	other := put(t, dir+"/other/bin/yarn", "#!/bin/sh\nexec something\n", 0o755)
	corepack := put(t, dir+"/lib/node_modules/corepack/dist/yarn.js", "", 0o755)
	cached := put(t, dir+"/.cache/node/corepack/v1/yarn/4.1.0/yarn.js", "", 0o644)
	put(t, outside+"/v1/yarn/4.1.0/yarn.js", "", 0o644)
	for _, c := range []struct{ real, manifest, want string }{
		{release, `{}`, release},
		{launcher, `{}`, release},
		{other, `{}`, ""},
		{corepack, `{"packageManager":"yarn@4.1.0+sha224.0123"}`, cached},
		{corepack, `{"packageManager":"yarn@4.2.0"}`, ""},
		{corepack, `{"packageManager":"yarn@^4"}`, ""},
		{corepack, `{"packageManager":"yarn@../../x"}`, ""},
		{corepack, `{}`, ""},
	} {
		if got, err := releaseOf(c.real, []byte(c.manifest), env, dir, ""); got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s with %s: %q %v", c.real, c.manifest, got, err)
		}
	}
	outsideEnv := callerenv.Capture([]string{"HOME=" + dir, "COREPACK_HOME=" + outside})
	if got, err := releaseOf(corepack, []byte(`{"packageManager":"yarn@4.1.0"}`), outsideEnv, dir, ""); err == nil {
		t.Errorf("corepack release outside operator home was accepted: %s", got)
	}
	inProject := put(t, dir+"/proj/cp/v1/yarn/4.1.0/yarn.js", "", 0o644)
	_ = inProject
	projEnv := callerenv.Capture([]string{"HOME=" + dir, "COREPACK_HOME=" + dir + "/proj/cp"})
	if got, err := releaseOf(corepack, []byte(`{"packageManager":"yarn@4.1.0"}`), projEnv, dir, dir+"/proj"); err == nil {
		t.Errorf("corepack release inside project was accepted: %s", got)
	}
}

func TestManagedShimIsConfinedToInstalls(t *testing.T) {
	base, _ := filepath.EvalSymlinks(t.TempDir())
	shims := base + "/mise/shims"
	installs := base + "/mise/installs"
	project := base + "/project"
	os.MkdirAll(installs, 0o755)
	os.MkdirAll(project, 0o755)
	put(t, shims+"/yarn", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n", 0o755)
	put(t, shims+"/node", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n", 0o755)
	put(t, base+"/bin/mise", "#!/bin/sh\n", 0o755)
	outsideYarn := put(t, base+"/outside/yarn.js", "#!/bin/sh\n", 0o755)
	outsideNode := put(t, base+"/outside/node", "#!/bin/sh\n", 0o755)
	insideYarn := put(t, installs+"/yarn/4.1.0/yarn.js", "#!/bin/sh\n", 0o755)
	insideNode := put(t, installs+"/node/22.0.0/bin/node", "#!/bin/sh\n", 0o755)
	h := &host.Host{
		Roots:  roots.Roots{Home: base},
		Caller: callerenv.Capture([]string{"PATH=" + shims + ":" + base + "/bin"}),
	}
	runWith := func(answers map[string]string) error {
		rt := &runtime{
			gate: &gate.Gate{Host: h},
			child: func(cmd *exec.Cmd, _ time.Duration) int {
				tool := cmd.Args[len(cmd.Args)-1]
				cmd.Stdout.Write([]byte(answers[tool] + "\n"))
				return 0
			},
		}
		return rt.find(project, []byte(`{}`), "")
	}
	if err := runWith(map[string]string{"yarn": outsideYarn, "node": insideNode}); err == nil {
		t.Error("shim answer for yarn outside installs/ was accepted")
	}
	if err := runWith(map[string]string{"yarn": insideYarn, "node": outsideNode}); err == nil {
		t.Error("shim answer for node outside installs/ was accepted")
	}
	if err := runWith(map[string]string{"yarn": insideYarn, "node": insideNode}); err != nil {
		t.Errorf("shim answers inside installs/ were rejected: %v", err)
	}
}

func TestAProgramOfTheProjectIsNotTheYarnOfTheCaller(t *testing.T) {
	dir := t.TempDir()
	mine := put(t, dir+"/bin/yarn", "", 0o755)
	theirs := put(t, dir+"/project/node_modules/.bin/yarn", "", 0o755)
	link := dir + "/bin/linked"
	if err := os.Symlink(theirs, link); err != nil {
		t.Fatal(err)
	}
	if got, err := program(mine, dir+"/project"); err != nil || got != mine {
		t.Errorf("%q %v", got, err)
	}
	for _, path := range []string{theirs, link, "bin/yarn", dir + "/absent"} {
		if got, err := program(path, dir+"/project"); err == nil {
			t.Errorf("%s is taken as %s", path, got)
		}
	}
}

func runtimeOf(environ ...string) *runtime {
	return &runtime{gate: &gate.Gate{Host: &host.Host{Caller: callerenv.Capture(environ)}}, scratch: "/s", rc: ".rc"}
}

func TestYarnInheritsNamedVariablesOnly(t *testing.T) {
	rt := runtimeOf("HOME=/home/x", "PATH=/bin", "LC_ALL=C", "SECRET=s3cr3t", "TOKEN=t0k3n",
		"YARN_NPM_REGISTRY_SERVER=https://r.example", "YARN_HTTPS_PROXY=http://user:proxypass@127.0.0.1:8080",
		"YARN_ENABLE_SCRIPTS=true", "YARN_IGNORE_PATH=0", "YARN_PLUGINS=", "YARN_NODE_LINKER=node-modules")
	if err := rt.environment([]string{"TOKEN"}); err != nil {
		t.Fatal(err)
	}
	want := []string{"PATH=/s/bin", "HOME=/s/home", "TMPDIR=/s/tmp", "YARN_IGNORE_PATH=1", "YARN_RC_FILENAME=.rc",
		"LC_ALL=C", "YARN_NPM_REGISTRY_SERVER=https://r.example", "YARN_HTTPS_PROXY=http://user:proxypass@127.0.0.1:8080", "YARN_NODE_LINKER=node-modules", "TOKEN=t0k3n"}
	if !reflect.DeepEqual(rt.env, want) || len(rt.uncarried) != 0 {
		t.Errorf("env=%q uncarried=%q", rt.env, rt.uncarried)
	}
	if got := string(rt.hide([]byte("a t0k3n and proxypass is s3cr3t"))); got != "a [hidden] and [hidden] is s3cr3t" {
		t.Error(got)
	}
	for _, entry := range []string{"YARN_PLUGINS=./x.js", "yarn_yarn_path=x", "YARN_RC_FILENAME=x", "YARN_LOCKFILE_FILENAME=x"} {
		if err := runtimeOf(entry).environment(nil); err == nil {
			t.Errorf("%s is carried", entry)
		}
	}
	for _, entry := range []string{
		"YARN_ENABLE_STRICT_SSL=false",
		`YARN_UNSAFE_HTTP_WHITELIST=["evil.example"]`,
		"YARN_DEFAULT_PROTOCOL=portal:",
		"YARN_NPM_PREAPPROVED_PACKAGES=*",
		"YARN_NPM_AUTH_TOKEN=super-secret-yarn-token",
		"YARN_NPM_AUTH_IDENT=user:pass",
		"YARN_HTTPS_CA_FILE_PATH=/tmp/ca.pem",
		"YARN_UNKNOWN_FUTURE_SETTING=1",
	} {
		rt := runtimeOf(entry)
		if err := rt.environment(nil); err != nil {
			t.Errorf("%s failed unexpectedly: %v", entry, err)
			continue
		}
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(rt.env, entry) {
			t.Errorf("%s was carried into Yarn's environment", entry)
		}
		if !slices.Contains(rt.uncarried, name) {
			t.Errorf("%s was silently dropped instead of recorded in uncarried: %v", entry, rt.uncarried)
		}
	}
}

func TestOnlySettingsThisYarnKnowsAreImposed(t *testing.T) {
	rt := runtimeOf()
	known := map[string]setting{"enableScripts": {}, "globalFolder": {}}
	rt.impose(known, map[string]string{"enableScripts": "false", "enableHardenedMode": "false", "globalFolder": "/a"})
	rt.impose(known, map[string]string{"globalFolder": "/b"})
	if want := []string{"YARN_ENABLE_SCRIPTS=false", "YARN_GLOBAL_FOLDER=/b"}; !reflect.DeepEqual(rt.imposed, want) {
		t.Errorf("%q", rt.imposed)
	}
}

func TestYarnPathMustBeCommittedInYarnrc(t *testing.T) {
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("/usr/bin/git", append([]string{"-C", proj}, args...)...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + proj, "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@t", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@t"}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	put(t, proj+"/scripts/existing.js", "console.log('hi')\n", 0o644)
	git("add", "scripts/existing.js")
	git("commit", "-qm", "init")
	// Uncommitted .yarnrc.yml pointing yarnPath at an already-committed JS file.
	put(t, proj+"/"+configFile, "yarnPath: scripts/existing.js\n", 0o644)
	h := &host.Host{Caller: callerenv.Capture(nil)}
	c := &command{
		project: settings{release: "scripts/existing.js"},
		raw:     map[string][]byte{},
		live:    map[string]string{},
	}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: proj}
	if file, stop := c.chosen(r); stop == nil {
		t.Fatalf("chosen accepted uncommitted yarnPath in %s: %s", configFile, file)
	}
	// Once .yarnrc.yml commits that yarnPath, chosen accepts it.
	git("add", configFile)
	git("commit", "-qm", "yarnPath")
	if file, stop := c.chosen(r); stop != nil || file != proj+"/scripts/existing.js" {
		t.Fatalf("chosen rejected committed yarnPath: file=%q stop=%+v", file, stop)
	}
}
