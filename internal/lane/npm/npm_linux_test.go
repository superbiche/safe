package npm

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
)

// newCommand is one npm command line, with the environment of its caller and
// what the lane said on stderr.
func newCommand(t *testing.T, line string, environ ...string) (*command, *lane.Run, func() string) {
	t.Helper()
	dir := t.TempDir()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stderr.Close() })
	c := &command{args: strings.Fields(line)}
	c.word, c.at, _ = npmgate.Locate(c.args)
	c.words = c.commandFirst()
	c.snapshot, c.projection = dir+"/snapshot", dir+"/projection"
	h := &host.Host{Name: "safe", Version: "1", Dir: dir, Caller: callerenv.Capture(environ), Roots: roots.Roots{Home: dir, Data: dir + "/data"}, Stdout: stderr, Stderr: stderr}
	r := &lane.Run{Gate: gate.New(h), Manager: c, Verb: npmgate.Canonical(c.word), Project: dir + "/project", Scratch: dir}
	return c, r, func() string {
		raw, _ := os.ReadFile(stderr.Name())
		return string(raw)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// --- the command line -----------------------------------------------------------------

func TestAnOptionReachesBothNpmRunsOrIsRefused(t *testing.T) {
	for _, c := range []struct{ line, projected, carried, selected, refused string }{
		{"install a@1.0.0 --save-dev --omit=dev --cpu=arm64", "install a@1.0.0 --save-dev --omit=dev --cpu=arm64", "--omit=dev --cpu=arm64", "", ""},
		{"ci --no-audit --ignore-scripts", "ci --no-audit --ignore-scripts", "", "", ""},
		{"install -w alpha b@1.0.0 --workspace=beta", "install -w alpha b@1.0.0 --workspace=beta", "", "-w alpha --workspace=beta", ""},
		{"install --workspaces --iwr", "install --workspaces --include-workspace-root", "", "--workspaces --include-workspace-root", ""},
		{"install --include-workspace-root=false", "install --no-include-workspace-root", "", "--no-include-workspace-root", ""},
		{"install --package-lock-only", "install --package-lock-only", "", "", ""},
		{"install --omit=scripts", "", "", "", "the option --omit, which cannot"},
		{"install --ignore-scripts=false", "", "", "", "the option --ignore-scripts, which cannot"},
		{"install --audit --fund=true --no-fund", "install --no-fund", "", "", ""},
		{"install --audit=x", "", "", "", "the option --audit, which cannot"},
		{"install --no-audit=x", "", "", "", "the option --no-audit, which cannot"},
		{"install --save-dev=true -E", "install --save-dev=true -E", "", "", ""},
		{"install --save-dev=false", "", "", "", "the option --save-dev, which cannot"},
		{"install a --no-save", "", "", "", "the option --no-save, which cannot"},
		{"install --no-bin-links --engine-strict=false -y", "install --no-bin-links --engine-strict=false -y", "--no-bin-links --engine-strict=false -y", "", ""},
		{"install --no-bin-links=true", "", "", "", "the option --no-bin-links, which cannot"},
		{"install a --omit dev --tag next --fetch-retries=5", "install a --omit=dev --tag=next --fetch-retries=5", "--omit=dev --tag=next --fetch-retries=5", "", ""},
		{"install a --tag --yes", "", "", "", "the option --tag, which cannot"},
		{"install a --registry=https://r.example/", "install a --registry=https://r.example/", "--registry=https://r.example/", "", ""},
		{"install a --registry=https://me:word@r.example/", "", "", "", "the option --registry, which cannot"},
		{"ci --no-color --unicode", "ci", "", "", ""},
		{"ci --json", "", "", "", "the option --json, which cannot"},
		{"install --lockfile-version=1", "", "", "", "the option --lockfile-version, which cannot"},
		{"install --install-strategy=nested", "", "", "", "the option --install-strategy, which cannot"},
		{"--ignore-scripts --omit dev install a", "install --ignore-scripts --omit=dev a", "--omit=dev", "", ""},
		{"install -D -- a b", "install -D a b", "", "", ""},
		{"install -- -g", "", "", "", "the option terminator -- before -g"},
		{"install --force=x", "", "", "", "the option --force, which cannot"},
		{"install a --legacy-peer-deps -f --prefer-offline --no-progress", "install a --legacy-peer-deps -f --prefer-offline --no-progress",
			"--legacy-peer-deps -f --prefer-offline --no-progress", "", ""},
		{"install --production", "install --omit=dev", "--omit=dev", "", ""},
		{"ci --only=prod --no-optional", "ci --omit=dev --omit=optional", "--omit=dev --omit=optional", "", ""},
		{"install --only=dev", "", "", "", "the option --only, which cannot"},
		{"install --production=false", "", "", "", "the option --production, which cannot"},
		{"ci --loglevel error -s", "ci", "", "", ""},
		{"ci --loglevel", "", "", "", "--loglevel without a value"},
		{"ci --silent=x", "", "", "", "the option --silent, which cannot"},
		{"install --allow-git=all", "", "", "", "the option --allow-git, which cannot"},
		{"install --min-release-age=0", "", "", "", "the option --min-release-age, which cannot"},
		{"install -w", "", "", "", "-w without a workspace member value"},
		{"install -w=alpha", "", "", "", "the option -w, which cannot"},
		{"install --workspace=", "", "", "", "--workspace with an empty value"},
		{"install -ws", "", "", "", "-ws is not accepted"},
		{"install --workspaces=maybe", "", "", "", "--workspaces with a value other than true or false"},
		{"install --iwr=1", "", "", "", "--iwr with a value other than true or false"},
		{"install a --package-lock-only=false --dry-run=false", "install a", "", "", ""},
		{"install a --package-lock-only --package-lock-only=false", "", "", "", "--package-lock-only with a value other than true"},
		{"ci --package-lock-only", "", "", "", "npm ci with --package-lock-only"},
		{"prune --package-lock-only", "", "", "", "npm prune with --package-lock-only"},
		{"update a @s/b", "update a @s/b", "", "", ""},
		{"update a@2.0.0", "", "", "", "naming what is no package of the registry to npm update"},
		{"dedupe a", "", "", "", "naming packages to npm dedupe"},
	} {
		cmd, r, _ := newCommand(t, c.line)
		stop := cmd.parse(r)
		if c.refused != "" {
			if stop == nil || stop.Code != 100 || stop.Kind != lane.CommandForm || !strings.HasPrefix(stop.Stake, c.refused) {
				t.Errorf("npm %s: %+v", c.line, stop)
			}
			continue
		}
		if stop != nil {
			t.Errorf("npm %s: refused: %s", c.line, stop.Stake)
			continue
		}
		if got := strings.Join(cmd.projected, " "); got != c.projected {
			t.Errorf("npm %s: the projection gets %q", c.line, got)
		}
		if got := strings.Join(cmd.carried, " "); got != c.carried {
			t.Errorf("npm %s: the frozen install gets %q", c.line, got)
		}
		if got := strings.Join(cmd.choice.args, " "); got != c.selected {
			t.Errorf("npm %s: the selection is %q", c.line, got)
		}
	}
}

// npm works on the directory of --prefix, or on the nearest one with a manifest
// or an installed tree, and for a workspace on the root above it.
func TestTheProjectIsTheOneNpmWorksOn(t *testing.T) {
	for _, c := range []struct{ line, here, project, words string }{
		{"install a", "", "", "install a"},
		{"install a", "/src/deep", "", "install a"},
		{"install a", "/installed/x", "/installed", "install a"},
		{"install a --prefix sub", "", "/sub", "install a"},
		{"-C ../sub install a", "/src", "/sub", "install a"},
		{"install a --prefix=sub --prefix=src", "", "", "install a --prefix=sub --prefix=src"},
		{"install a --prefi=sub", "", "", "install a --prefi=sub"},
		{"install a -- --prefix=sub", "", "", "install a -- --prefix=sub"},
	} {
		cmd, r, _ := newCommand(t, c.line)
		base := r.Project
		write(t, base+"/package.json", "{}")
		write(t, base+"/sub/package.json", "{}")
		write(t, base+"/src/deep/x.js", "")
		write(t, base+"/installed/node_modules/a/package.json", "{}")
		write(t, base+"/installed/x/y", "")
		r.Gate.Dir = base + c.here
		if stop := cmd.locate(r); stop != nil {
			t.Errorf("npm %s: %+v", c.line, stop)
			continue
		}
		if r.Project != base+c.project || strings.Join(cmd.words, " ") != c.words || cmd.here != base+c.here {
			t.Errorf("npm %s in %s: %s, %q", c.line, c.here, r.Project, cmd.words)
		}
	}
	cmd, r, _ := newCommand(t, "install a --prefix gone")
	write(t, r.Project+"/package.json", "{}")
	r.Gate.Dir = r.Project
	if stop := cmd.locate(r); stop == nil || !strings.Contains(stop.Stake, "the directory of --prefix") {
		t.Errorf("a directory that is not there: %+v", stop)
	}
}

func TestEveryNpmLineHoldsTheLanesSettings(t *testing.T) {
	l := lines{cache: "/c", logs: "/l", days: 3, alone: true, projected: []string{"install", "a@1.0.0"}, carried: []string{"--omit=dev"}, allowRemote: true}
	for what, args := range map[string][]string{"projection": l.projection(), "install": l.install(), "check": l.check()} {
		for _, flag := range []string{"--ignore-scripts", "--git=/bin/false", "--allow-git=none", "--cache=/c", "--logs-dir=/l", "--logs-max=0",
			"--replace-registry-host=never", "--update-notifier=false", "--min-release-age=3", "--min-release-age-exclude=", "--no-workspaces"} {
			if !slices.Contains(args, flag) {
				t.Errorf("the %s line has no %s: %v", what, flag, args)
			}
		}
		if remote := slices.Contains(args, "--allow-remote=all"); remote != (what == "projection") {
			t.Errorf("the %s line: allow-remote %v", what, remote)
		}
		if omit := slices.Contains(args, "--omit=dev"); omit != (what != "projection") {
			t.Errorf("the %s line: a carried option %v", what, omit)
		}
	}
	if args := l.archive("a@1.0.0", "/d"); !slices.Contains(args, "--no-workspaces") || !slices.Contains(args, "--ignore-scripts") || !slices.Contains(args, "--cache=/c") {
		t.Errorf("the archive line: %v", args)
	}
	if args := l.projection(); args[0] != "--package-lock-only" || l.install()[0] != "ci" || l.check()[1] != "--dry-run" {
		t.Errorf("%v", args)
	}
	l.excludes, l.alone, l.allowRemote = []string{"b", "a"}, false, false
	args := strings.Join(l.projection(), " ")
	if !slices.Contains(l.archive("a@1.0.0", "/d"), "--no-workspaces") {
		t.Error("the archive of a workspace root's package is asked for without the pin")
	}
	if !strings.Contains(args, "--min-release-age-exclude=b --min-release-age-exclude=a") || strings.Contains(args, "exclude= ") || strings.Contains(args, "--no-workspaces") || strings.Contains(args, "remote=") {
		t.Errorf("%s", args)
	}
}

// A package.json that appears above the project after the check must not reach
// npm, so the pin does not wait for one to be there.
func TestAProjectWithoutWorkspacesIsPinnedWhateverIsAbove(t *testing.T) {
	for _, c := range []struct {
		own, above string
		pinned     bool
	}{
		{`{"name":"p"}`, "", true},
		{`{"name":"p"}`, `{"name":"above"}`, true},
		{`{"name":"p","workspaces":null}`, "", true},
		{`{"name":"p","workspaces":["a"]}`, "", false},
		{`{"name":"p","workspaces":["a"]}`, `{"name":"above"}`, false},
	} {
		cmd, r, _ := newCommand(t, "ci")
		write(t, r.Project+"/package.json", c.own)
		if c.above != "" {
			write(t, filepath.Dir(r.Project)+"/package.json", c.above)
		}
		if stop := cmd.above(r); stop != nil {
			t.Fatalf("%s under %q: %v", c.own, c.above, stop)
		}
		if cmd.alone != c.pinned {
			t.Errorf("%s under %q: pinned %v", c.own, c.above, cmd.alone)
		}
	}
}

// A manifest above the project that is one thing when it is listed and another
// when it is read leaves the question open: the lane stops, for a project and
// for a workspace root alike, before npm is asked anything.
func TestAManifestThatChangesWhileItIsReadStopsTheCommand(t *testing.T) {
	const selects = `{"name":"outer","workspaces":["p"]}`
	for _, c := range []struct {
		name, want string
		linked     bool
		change     func(manifest, target string) error
	}{
		{"removed", "it was there, then gone", false, func(manifest, _ string) error { return os.Remove(manifest) }},
		{"its target removed", "its link's target was there, then not", true, func(_, target string) error { return os.Remove(target) }},
		{"unreadable", "it was readable, then not", false, func(manifest, _ string) error { return os.Chmod(manifest, 0) }},
		{"a directory", "it was a regular file, then not", false, func(manifest, _ string) error {
			return errors.Join(os.Remove(manifest), os.Mkdir(manifest, 0o755))
		}},
	} {
		for _, root := range []bool{false, true} {
			if c.name == "unreadable" && (root || os.Geteuid() == 0) || root && c.name != "removed" {
				continue // a workspace root is refused for these shapes even when they stand
			}
			cmd, r, _ := newCommand(t, "ci")
			dir := filepath.Dir(r.Project)
			manifest, target := dir+"/package.json", dir+"/outer.json"
			if c.linked {
				write(t, target, selects)
				if err := os.Symlink("outer.json", manifest); err != nil {
					t.Fatal(err)
				}
			} else {
				write(t, manifest, selects)
			}
			listed := ancestors(r.Project)
			if err := c.change(manifest, target); err != nil {
				t.Fatal(err)
			}
			_, _, stop := cmd.memberOf(r, listed[0], 0, root)
			if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, "changed between the lane's listing and its reading ("+c.want+")") {
				t.Errorf("%s, root %v: %+v", c.name, root, stop)
			}
		}
	}
}

func TestGlobalModeHasOnePlainForm(t *testing.T) {
	for line, want := range map[string]string{
		"install -g a@1.0.0":            "global",
		"install --global a@1.0.0":      "global",
		"install -g true":               "refused",
		"install --global=true a@1.0.0": "refused",
		"install --no-global":           "refused",
		"install --location=global a":   "refused",
		"install a@1.0.0":               "project",
		"install -- -g":                 "project",
	} {
		c, r, _ := newCommand(t, line)
		got := "project"
		if globalForm(r, c.args) != nil {
			got = "refused"
		} else if plainGlobal(c.args) {
			got = "global"
		}
		if got != want {
			t.Errorf("npm %s: %s", line, got)
		}
	}
}

func TestAnInputOfNpmsStartUpIsNeverAnsweredAway(t *testing.T) {
	for _, c := range []struct {
		line, variable string
		want           bool
	}{
		{"install a", "", false},
		{"install a --node-options=x", "", true},
		{"install a --script-sh x", "", true},
		{"install a --cache=/x", "", true},
		{"install a", "npm_config_script_shell=/x", true},
		{"install a", "NPM_CONFIG_SCRIPT-SHELL=/x", true},
		{"install a", "npm_config_registry=https://x.invalid", false},
		{"install a", "NODE_OPTIONS=--max-old-space-size=1", true},
		{"install a", "npm_config_userconfig=", false},
	} {
		cmd, r, _ := newCommand(t, c.line, c.variable)
		if cmd.StartupInput(r) != c.want {
			t.Errorf("npm %s with %q: %v", c.line, c.variable, !c.want)
		}
	}
}

func TestTheQuestionBeforeTheLaneNeverChecksForAnUpdate(t *testing.T) {
	const off = "--update-notifier=false"
	for line, want := range map[string]string{
		"root a":                                                          "root a",
		"root --update-notifier a":                                        "root --update-notifier " + off + " a",
		"root --update-notifier true a":                                   "root --update-notifier true " + off + " a",
		"root --update-n=true a":                                          "root --update-n=true " + off + " a",
		"root --no-no-update-notifier":                                    "root --no-no-update-notifier " + off,
		"root --NO-up a":                                                  "root --NO-up " + off + " a",
		"root --userconfig a --unknown value":                             "root --userconfig a --unknown value",
		"root --no- a":                                                    "root --no- a",
		"root -update-notifier true a":                                    "root -update-notifier true " + off + " a",
		"root --NO-no-update-notifier true a":                             "root --NO-no-update-notifier true " + off + " a",
		"root --no-update-notifier false false":                           "root --no-update-notifier false " + off + " false",
		"root --update-notifier=true true":                                "root --update-notifier=true " + off + " true",
		"root --update-notifier null":                                     "root --update-notifier " + off + " null",
		"root --update-notifier -- true":                                  "root --update-notifier " + off + " -- true",
		"root --browser --- a --update-notifier":                          "root --browser --- a --update-notifier " + off,
		"root --userconfig --update-notifier true":                        "root --userconfig --update-notifier true " + off,
		"root update-notifier --update-notifier-x=true --user-agent=a -g": "root update-notifier --update-notifier-x=true --user-agent=a -g",
	} {
		if got := strings.Join(withoutUpdateCheck(strings.Fields(line)), " "); got != want {
			t.Errorf("%s: %s", line, got)
		}
	}
}

// --- the environment --------------------------------------------------------------------

func TestTheEnvironmentOfNpmIsBuiltFromNothing(t *testing.T) {
	_, r, _ := newCommand(t, "install", "HOME=/h", "PATH=/evil", "MISE_X=1", "NODE_PATH=/x", "SSH_AUTH_SOCK=/x", "GIT_DIR=/x", "CI=1", "LC_ALL=C",
		"npm_config_registry=https://r.invalid", "NPM_CONFIG_IGNORE_SCRIPTS=false", "npm_config_allow-git=all", "npm_config_node_options=--require x", "TOKEN=secret",
		"NODE_OPTIONS=--max-old-space-size=100")
	rt := runtime{gate: r.Gate, node: "/n/bin/node"}
	if err := rt.environment(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(rt.env)
	if want := []string{"HOME=/h", "LC_ALL=C", "NODE_OPTIONS=--max-old-space-size=100", "PATH=/n/bin:/usr/local/bin:/usr/bin:/bin", "npm_config_registry=https://r.invalid"}; !reflect.DeepEqual(rt.env, want) {
		t.Errorf("%q", rt.env)
	}
	rt.carry("TOKEN")
	rt.carry("TOKEN")
	rt.carry("UNSET")
	if got := strings.Count(strings.Join(rt.env, "\n"), "TOKEN=secret"); got != 1 || len(rt.env) != 6 {
		t.Errorf("a credential npm's configuration names: %q", rt.env)
	}
	_, r, _ = newCommand(t, "install", "NODE_OPTIONS=--require /x.js")
	rt = runtime{gate: r.Gate, node: "/n/bin/node"}
	if err := rt.environment(); err == nil {
		t.Error("a preload was dropped without a word")
	}
}

func TestAVariableCannotSendNpmElsewhere(t *testing.T) {
	project := t.TempDir()
	for variable, want := range map[string]bool{
		"npm_config_cache=/var/x":                 false,
		"npm_config_cache=":                       false,
		"npm_config_registry=~/x":                 false,
		"npm_config_cache=~/x":                    true,
		"npm_config_cache=/a/${B}":                true,
		"npm_config_userconfig=rc":                true,
		"NPM_CONFIG_LOGS-DIR=" + project + "/l":   true,
		"npm_config_prefix= " + project + "/new ": true,
		"npm_config_globalconfig=/a\nb":           true,
	} {
		if got := destinations(callerenv.Capture([]string{variable}), project); (len(got) == 1) != want {
			t.Errorf("%q: %v", variable, got)
		}
	}
	env := callerenv.Capture([]string{"PREFIX=/x", "npm_config_Workspace=a", "npm_config_workspaces="})
	if got := selectors(env); !reflect.DeepEqual(got, []string{"PREFIX"}) {
		t.Errorf("%v", got)
	}
	if got := workspaceSelectors(env); !reflect.DeepEqual(got, []string{"npm_config_Workspace"}) {
		t.Errorf("%v", got)
	}
}

// --- workspaces ---------------------------------------------------------------------------

func TestASelectionMeansWhatNpmMeans(t *testing.T) {
	members := []member{{path: "packages/alpha", name: "@ws/alpha"}, {path: "packages/beta", name: "beta"}, {path: "packages/alpha/deep", name: "deep"}, {path: "tools", name: "packages"}}
	for _, c := range []struct{ line, selected, targets, refused string }{
		{"install", "", "", ""},
		{"install -w beta", "packages/beta", "packages/beta", ""},
		{"install -w @ws/alpha", "packages/alpha", "packages/alpha", ""},
		{"install -w ./packages//alpha/", "packages/alpha packages/alpha/deep", "packages/alpha packages/alpha/deep", ""},
		{"install -w packages", "packages/alpha packages/beta tools", "packages/alpha packages/beta tools", ""},
		{"install -w beta --iwr", "packages/beta", " packages/beta", ""},
		{"install --workspaces", "packages/alpha packages/beta packages/alpha/deep tools", "packages/alpha packages/beta packages/alpha/deep tools", ""},
		{"install --no-workspaces", "", "<root>", ""},
		{"install --workspaces -w beta", "", "", "combining"},
		{"install -w gamma", "", "", "workspace selection gamma matches no workspace member"},
		{"install -w pack*", "", "", "workspace selection pack* (contains a glob"},
		{"install -w /abs", "", "", "workspace selection /abs (an absolute path"},
		{"install -w packages/../tools", "", "", "workspace selection packages/../tools (contains a .. segment"},
	} {
		cmd, r, _ := newCommand(t, c.line)
		cmd.members = members
		stop := cmd.parse(r)
		if stop == nil {
			stop = cmd.choose(r)
		}
		if c.refused != "" {
			if stop == nil || stop.Kind != lane.CommandForm || !strings.HasPrefix(stop.Stake, c.refused) {
				t.Errorf("npm %s: %+v", c.line, stop)
			}
			continue
		}
		targets := strings.Join(cmd.targets, " ")
		if len(cmd.targets) == 1 && targets == "" {
			targets = "<root>"
		}
		if stop != nil || strings.Join(cmd.selected, " ") != c.selected || targets != c.targets {
			t.Errorf("npm %s: %+v, selected %v, targets %q", c.line, stop, cmd.selected, cmd.targets)
		}
	}
}

func TestOnlyTheNamedManifestsMayChange(t *testing.T) {
	for _, c := range []struct {
		line, changes string
		published     string
		refused       string
	}{
		{"install a@1.0.0", "package.json", "package.json", ""},
		{"install a@1.0.0 -w beta", "packages/beta/package.json", "packages/beta/package.json", ""},
		{"install a@1.0.0 -w beta", "package.json", "", "the projection modified root package.json"},
		{"install a@1.0.0 -w beta --iwr", "package.json", "package.json", ""},
		{"install a@1.0.0 -w beta", "packages/alpha/package.json", "", "the projection modified packages/alpha/package.json"},
		{"install", "package.json", "", "the projection modified root package.json"},
		{"update", "packages/alpha/package.json", "", "npm update with save enabled rewrote packages/alpha/package.json"},
	} {
		cmd, r, _ := newCommand(t, c.line)
		cmd.members, cmd.rooted = []member{{path: "packages/alpha", name: "alpha"}, {path: "packages/beta", name: "beta"}}, true
		if stop := cmd.parse(r); stop != nil {
			t.Fatal(stop.Stake)
		}
		if stop := cmd.choose(r); stop != nil {
			t.Fatal(stop.Stake)
		}
		for _, rel := range []string{"package.json", "packages/alpha/package.json", "packages/beta/package.json"} {
			write(t, cmd.snapshot+"/"+rel, "{}")
			text := "{}"
			if rel == c.changes {
				text = "{ }"
			}
			write(t, cmd.projection+"/"+rel, text)
		}
		stop := cmd.rewritten(r)
		if c.refused != "" {
			if stop == nil || !strings.HasPrefix(stop.Stake, c.refused) {
				t.Errorf("npm %s, %s changed: %+v", c.line, c.changes, stop)
			}
		} else if stop != nil || strings.Join(cmd.changed, " ") != c.published || len(cmd.kept) != 2 {
			t.Errorf("npm %s, %s changed: %+v %v %v", c.line, c.changes, stop, cmd.changed, cmd.kept)
		}
	}
}

func TestADroppedMemberIsNamedByAPlainPath(t *testing.T) {
	packages := map[string]any{"": map[string]any{}}
	for name, path := range map[string]string{"alpha": "packages/alpha", "beta": "packages/beta", "@s/gamma": "packages/gamma", "abs": "/etc", "up": "../x", "back": `a\b`,
		"tree": "node_modules/x", "eq": "packages/a=x", "sp": "packages/my pkg", "nl": "packages/a\n"} {
		packages[path] = map[string]any{"name": name}
		packages["node_modules/"+name] = map[string]any{"resolved": path, "link": true}
	}
	packages["node_modules/a/node_modules/deep"] = map[string]any{"resolved": "packages/deep", "link": true}
	packages["packages/deep"] = map[string]any{}
	packages["node_modules/nowhere"] = map[string]any{"resolved": "packages/nowhere", "link": true}
	raw, _ := json.Marshal(map[string]any{"packages": packages})
	file := t.TempDir() + "/lock.json"
	write(t, file, string(raw))
	if got := droppedMembers(file, []string{"packages/alpha"}); !reflect.DeepEqual(got, []string{"packages/beta", "packages/gamma"}) {
		t.Errorf("%q", got)
	}
}

// --- npm's configuration ----------------------------------------------------------------------

// Every cause the script can give has words: one without them would read as a
// broken installation.
func TestEveryCauseOfTheProbeHasWords(t *testing.T) {
	causes := map[string]bool{}
	for _, found := range regexp.MustCompile(`(?:cause: |reason\()'([a-z_]+)'`).FindAllStringSubmatch(string(probeScript), -1) {
		causes[found[1]] = true
	}
	if len(causes) < 11 {
		t.Fatalf("the script's causes are not where this test looks: %v", causes)
	}
	for cause := range causes {
		f := finding{Cause: cause, Key: "k", Variable: "V", Layer: "user"}
		detail, _, known := f.text()
		if !known || detail == "" {
			t.Errorf("%s has no words", cause)
		}
		cmd, r, _ := newCommand(t, "install")
		stop := cmd.refuse(r, f)
		if stop.Code != 100 || cmd.startup != (cause == "startup") {
			t.Errorf("%s: %+v, start-up %v", cause, stop, cmd.startup)
		}
		if safe := stop.Kind == ""; safe != slices.Contains([]string{"startup", "control_variable", "alternate_config", "untrusted_expansion", "invariant", "changed_config"}, cause) {
			t.Errorf("%s: the operator can answer it: %v", cause, !safe)
		}
	}
	if _, _, known := (finding{Cause: "new"}).text(); known {
		t.Error("an unknown cause has words")
	}
	cmd, r, _ := newCommand(t, "install")
	if stop := cmd.refuse(r, finding{Cause: "invariant", Key: "workspaces"}); !strings.Contains(stop.Stake, "did not honour --no-workspaces") {
		t.Errorf("%+v", stop)
	}
}

// A setting of a file is the project's or the operator's: only there can it
// leave the lane.
func TestASettingLeavesTheLaneOnlyFromAFile(t *testing.T) {
	for layer, leaves := range map[string]bool{"project": true, "user": true, "global": true, "builtin": true, "env": false, "cli": false, "default": false} {
		for _, committed := range []bool{true, false} {
			cmd, r, _ := newCommand(t, "install")
			write(t, r.Project+"/package.json", "{}")
			write(t, r.Project+"/.npmrc", "install-strategy=nested\n")
			for _, args := range []string{"init -q", "add -A", "-c user.name=t -c user.email=t@example.invalid commit -qm base"} {
				git := exec.Command("git", strings.Fields(args)...)
				git.Dir, git.Env = r.Project, []string{"PATH=" + os.Getenv("PATH"), "HOME=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
				if out, err := git.CombinedOutput(); err != nil {
					t.Fatalf("git %s: %v\n%s", args, err, out)
				}
			}
			if !committed {
				write(t, r.Project+"/package.json", "{ }")
			}
			stop := cmd.refuse(r, finding{Cause: "setting", Key: "install-strategy", Layer: layer})
			if left := stop.Route == lane.HandOver; left != (leaves && committed) {
				t.Errorf("%s, committed %v: %+v", layer, committed, stop)
			}
		}
	}
}

// --- npm's own words ------------------------------------------------------------------------------

func TestTheVersionNpmHoldsBackIsReadFromItsError(t *testing.T) {
	const tail = " with a date before 12/20/2026, 1:00:00 PM.\nnpm error notarget In most cases...\n"
	for _, c := range []struct{ said, name, wanted string }{
		{"npm error code ETARGET\nnpm error notarget No matching version found for @scope/pkg@^2.0.0" + tail, "@scope/pkg", "@scope/pkg@^2.0.0"},
		{"npm ERR! notarget No matching version found for pkg@1.2.3" + tail, "pkg", "pkg@1.2.3"},
		{"npm error notarget No matching version found for pkg@>=1 <2" + tail, "pkg", "pkg@>=1 <2"},
		{"npm error notarget No matching version found for pkg@9.9.9.\n", "", ""},
		{"something npm error notarget No matching version found for pkg@1" + tail, "", ""},
		{"npm error notarget No matching version found for pkg" + tail, "", ""},
		{"", "", ""},
	} {
		if name, wanted := heldBack([]byte(c.said)); name != c.name || wanted != c.wanted {
			t.Errorf("%q: %q %q", c.said, name, wanted)
		}
	}
}

func TestNpmsErrorIsShownWithoutItsManual(t *testing.T) {
	_, r, said := newCommand(t, "install")
	stop := failed(r, "the projection failed", []byte("npm warn x\nnpm error code EBAD\nnpm error \x1b[31mbad https://u:p@h.invalid/\nnpm error Install a package\nnpm error\nnpm error Usage:\nnpm error npm install\n"), 7, "fix it")
	if stop.Code != 7 || stop.Stake != "the projection failed with npm exit 7 (code EBAD); npm's diagnostic is above" {
		t.Errorf("%+v", stop)
	}
	text := said()
	if !strings.Contains(text, "npm: code EBAD\n") || strings.Contains(text, "\x1b") || strings.Contains(text, "u:p@") || strings.Contains(text, "Usage") || strings.Contains(text, "Install a package") {
		t.Errorf("%q", text)
	}
	if stop := failed(r, "x", nil, 1, ""); stop.Stake != "x with npm exit 1; npm printed nothing" {
		t.Errorf("%+v", stop)
	}
	if stop := failed(r, "x", []byte("Killed\n"), 137, ""); stop.Stake != "x with npm exit 137; npm printed no error line that could be read, so the end of its output is above" {
		t.Errorf("%+v", stop)
	}
}

// --- the version manager's trust ----------------------------------------------------------------------

func TestTheManagersListIsReadInTheFormsItPrints(t *testing.T) {
	const fixture = "../../../tests/fixtures/manager-trust/trusted_config_paths.mise-2026.12.5"
	printed, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(fixture + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if got, ok := tomlStrings(strings.TrimRight(string(printed), "\n")); !ok || !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
	if got, ok := tomlStrings("[]"); !ok || len(got) != 0 {
		t.Errorf("%q %v", got, ok)
	}
	for _, text := range []string{"", "[", "[ ]", `["a",]`, `["a","b"]`, `["a", ]`, `["a"`, `["a`, `["a\q"]`, `["a\x41"]`, `["\ud800"]`, "[\"a\nb\"]", "['a\x01']", `[a]`, `["a"] `, `["a\`, `["\`} {
		if got, ok := tomlStrings(text); ok {
			t.Errorf("%q is read as %q", text, got)
		}
	}
}

// --- what a project may hold ------------------------------------------------------------------------------

func TestALockfileIsReadByItsShape(t *testing.T) {
	for text, want := range map[string]bool{
		`{"lockfileVersion":3,"packages":{}}`:   true,
		`{"lockfileVersion":2,"packages":{}}`:   true,
		`{"lockfileVersion":1,"packages":{}}`:   false,
		`{"lockfileVersion":3}`:                 false,
		`{"lockfileVersion":"3","packages":{}}`: false,
		`{}`:                                    false,
		``:                                      false,
	} {
		if current([]byte(text)) != want {
			t.Errorf("%s: %v", text, !want)
		}
	}
}

func TestThePlacesScriptsRunFromAreTheOperatorsToPaste(t *testing.T) {
	c := &command{}
	if got := c.RunScripts([]string{"./node_modules/a", "./node_modules/b"}, true); !strings.HasPrefix(got, "npm rebuild ./node_modules/a ./node_modules/b (the listed packages;") {
		t.Error(got)
	}
	if got := c.RunOwnScripts("packages/a", []string{"preinstall", "install"}); got != "npm run preinstall -w packages/a --ignore-scripts; npm run install -w packages/a --ignore-scripts" {
		t.Error(got)
	}
	if projectlane.ValidWorkspaceRel("packages/a;x") {
		t.Error("a workspace path could end the command")
	}
}
