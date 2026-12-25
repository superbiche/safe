//go:build linux

package composer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
)

func documentOf(t *testing.T, raw string) object {
	t.Helper()
	doc, err := decodeObject([]byte(raw))
	if err != nil {
		t.Fatal(raw, err)
	}
	return doc
}

func TestRepositories(t *testing.T) {
	for raw, want := range map[string]string{
		`{}`: "|",
		`{"repositories":[{"type":"composer","url":"https://repo.packagist.org"}]}`:                                 "|",
		`{"repositories":[{"type":"path","url":"packages/*"},{"type":"vcs","url":"git@example.invalid:a/b.git"}]}`:  "path vcs|",
		`{"repositories":{"a":{"type":"composer","url":"https://satis.example.invalid","only":["a/*"]}}}`:           "composer|",
		`{"repositories":[{"type":"composer","url":"https://satis.example.invalid","options":{"ssl":{}}}]}`:         "|a composer repository with options of its own",
		`{"repositories":[{"type":"path","url":"packages/a","options":{"symlink":false}}]}`:                         "path|",
		`{"repositories":[{"packagist.org":false}]}`:                                                                "|",
		`{"repositories":{"packagist.org":false}}`:                                                                  "|",
		`{"repositories":[{"type":"package","package":{"name":"a/b","version":"1","dist":{"url":"https://x"}}}]}`:   "package|",
		`{"repositories":[{"type":"path","url":"../b"}]}`:                                                           "|a path repository outside the project",
		`{"repositories":[{"type":"path","url":"*/b"}]}`:                                                            "|a path repository outside the project",
		`{"repositories":[{"type":"vcs","url":"/srv/b"},{"type":"composer","url":"http://satis.example.invalid"}]}`: "|a composer repository without TLS or SSH, a vcs repository without TLS or SSH",
		`{"repositories":[{"type":"artifact","url":"zips"}]}`:                                                       "|a repository of the type artifact",
	} {
		followed, others := repositories(documentOf(t, raw))
		var kinds []string
		for _, one := range followed {
			kinds = append(kinds, one.kind)
		}
		if got := strings.Join(kinds, " ") + "|" + strings.Join(others, ", "); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
}

func TestSourceOf(t *testing.T) {
	for address, want := range map[string]string{
		"https://api.github.com/repos/Acme/shop/zipball/" + ref:             "https://github.com/acme/shop",
		"git@github.com:acme/shop.git":                                      "https://github.com/acme/shop",
		"https://github.com/acme/shop/releases/download/1/s.zip":            "https://github.com/acme/shop",
		"https://downloads.example.invalid/plugin/seo.1.2.zip":              "https://downloads.example.invalid/plugin",
		"https://dist.example.invalid/shop-1.zip":                           "https://dist.example.invalid/shop-1.zip",
		"https://gitlab.com/api/v4/projects/1/repository/archive.zip?sha=1": "https://gitlab.com/api/v4/projects/1/repository/archive.zip",
		"http://dist.example.invalid/plugin/shop-1.zip":                     "",
	} {
		if got := sourceOf(address); got != want {
			t.Errorf("%s: %q", address, got)
		}
	}
}

func zipEntry(name, version, address, reference string) string {
	return `{"name":"` + name + `","version":"` + version + `","type":"library","dist":{"type":"zip","url":"` + address + `","reference":"` + reference + `"}}`
}

func TestWhatTheProjectAlreadyTakes(t *testing.T) {
	other := strings.Repeat("a", 40)
	github := func(owner, at string) string { return "https://api.github.com/repos/" + owner + "/shop/zipball/" + at }
	old, moved := zipEntry("acme/shop", "1.0.0", github("acme", ref), ref), zipEntry("acme/shop", "1.1.0", github("acme", other), other)
	fork := zipEntry("acme/shop", "1.1.0", github("evil", other), other)
	branch := func(version, at string) string { return strings.ReplaceAll(entry("acme/shop", version, ""), ref, at) }
	declared := `{"repositories":[{"type":"vcs","url":"https://github.com/acme/shop"},{"type":"composer","url":"https://satis.example.invalid"}]}`
	satis := zipEntry("acme/new", "1.0.0", "https://satis.example.invalid/dist/new.zip", "")
	for _, tc := range []struct {
		what, before, disk, manifest, plan string
		want                               bool
	}{
		{"the same entry", old, old, `{}`, old, true},
		{"another version of the same repository", old, old, `{}`, moved, true},
		{"another repository", old, old, `{}`, fork, false},
		{"a new package", "", "", `{}`, moved, false},
		{"a new package of a repository the project declares", "", "", declared, moved, true},
		{"a fork of a declared repository", "", "", declared, fork, false},
		{"a new package of a declared registry", "", "", declared, satis, true},
		{"an entry that only an uncommitted lockfile has", old, moved, declared, moved, false},
		{"a branch that moved", branch("dev-main", ref), branch("dev-main", ref), `{}`, branch("dev-main", other), true},
		{"another branch", branch("dev-main", ref), branch("dev-main", ref), `{}`, branch("dev-next", other), false},
		{"a branch in place of a release", branch("1.0.0", ref), branch("1.0.0", ref), declared, branch("dev-main", other), false},
		{"a package of Packagist that says it is not", branch("1.0.0", ref), branch("1.0.0", ref), `{}`, moved, false},
	} {
		from, _ := repositories(documentOf(t, tc.manifest))
		s := &states{before: lockOf(t, tc.before, ""), disk: lockOf(t, tc.disk, ""), declared: from}
		if got := s.established(lockOf(t, tc.plan, "").packages[0]); got != tc.want {
			t.Errorf("%s: %v", tc.what, got)
		}
	}
}

func commandOf(t *testing.T, project string) (*command, *lane.Run) {
	t.Helper()
	c := &command{snapshot: t.TempDir(), live: map[string]string{}, rt: runtime{env: []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}}}
	c.settings.allow = []allowance{{readAllowances(true)[0].pattern, true}}
	return c, &lane.Run{Project: project, Manager: c}
}

func laneGate(t *testing.T) *gate.Gate {
	t.Helper()
	dir := t.TempDir()
	return gate.New(&host.Host{Name: "safe", Version: "1", Dir: dir, Caller: callerenv.Capture(nil), Roots: roots.Roots{Home: dir, Config: dir, Data: dir}, Stdout: os.Stderr, Stderr: os.Stderr})
}

func pluginEntry(name, version string) string {
	return strings.Replace(entry(name, version, ""), `"library"`, `"composer-plugin"`, 1)
}

func TestPlugins(t *testing.T) {
	const pair = "pestphp/pest-plugin|evil/plugin"
	packages := pluginEntry("pestphp/pest-plugin", "1.0.0") + "," + pluginEntry("evil/plugin", "1.0.0")
	sorted := func(c *command, r *lane.Run, own string, lock *lockfile) string {
		listed, others := c.sortPlugins(r, manifest{documentOf(t, own)}, lock)
		var names []string
		for _, other := range others {
			names = append(names, other.name)
		}
		return strings.Join(listed, ",") + "|" + strings.Join(names, ",")
	}
	for rules, want := range map[string]string{
		`true`:                                   pair,
		`false`:                                  "|",
		`{"pestphp/*":true,"evil/plugin":false}`: "pestphp/pest-plugin|",
		`{"evil/*":true,"evil/plugin":false}`:    "|evil/plugin",
		`{"EVIL/PLUGIN":true}`:                   "|evil/plugin",
	} {
		c, r := commandOf(t, t.TempDir())
		c.settings.allow = readAllowances(documentOf(t, `{"allow-plugins":`+rules+`}`)["allow-plugins"])
		if got := sorted(c, r, `{}`, lockOf(t, packages, "")); got != want {
			t.Errorf("%s: %s", rules, got)
		}
	}
	c, r := commandOf(t, t.TempDir())
	c.line.noDev = true
	if got := sorted(c, r, `{}`, lockOf(t, "", packages)); got != "|" {
		t.Errorf("a plugin that is not installed runs: %s", got)
	}
	c, r = commandOf(t, t.TempDir())
	c.settings.allow = nil
	lock := lockOf(t, packages, "")
	if got := sorted(c, r, `{}`, lock); got != "|" {
		t.Errorf("without a rule Composer runs no plugin of a lockfile of 2.2 and later: %s", got)
	}
	lock.pluginAPI = "2.1.0"
	if got := sorted(c, r, `{}`, lock); got != pair {
		t.Errorf("a lockfile of before 2.2 without a rule has its plugins active: %s", got)
	}
}

func TestPluginsWithACondition(t *testing.T) {
	typed := func(kind string) string {
		return "," + strings.Replace(entry("acme/shop", "1.0.0", ""), `"library"`, `"`+kind+`"`, 1)
	}
	for _, tc := range []struct {
		what, plugin, version, own, more string
		frozen, quiet                    bool
	}{
		{"installers with libraries", "composer/installers", "v2.3.0", `{}`, typed("symfony-bundle"), false, true},
		{"installers with a framework's package", "composer/installers", "v2.3.0", `{}`, typed("wordpress-plugin"), true, false},
		{"a later installers with a type of its own", "composer/installers", "v2.4.0", `{}`, typed("novelty-module"), true, false},
		{"a branch installers with a type of its own", "composer/installers", "dev-main", `{}`, typed("novelty-module"), true, false},
		{"installers with installer-paths by package name", "composer/installers", "v2.3.0", `{"extra":{"installer-paths":{"custom/{$name}/":["acme/shop"]}}}`, "," + entry("acme/shop", "1.0.0", ""), false, false},
		{"installers with installer-paths by vendor", "composer/installers", "v2.3.0", `{"extra":{"installer-paths":{"custom/{$name}/":["vendor:acme"]}}}`, "," + entry("acme/shop", "1.0.0", ""), false, false},
		{"installers with installer-paths by type", "composer/installers", "v2.3.0", `{"extra":{"installer-paths":{"custom/{$name}/":["type:library"]}}}`, "," + entry("acme/shop", "1.0.0", ""), false, false},
		{"installers with installer-paths matching nothing", "composer/installers", "v2.3.0", `{"extra":{"installer-paths":{"custom/{$name}/":["type:drupal-module"]}}}`, "," + entry("acme/shop", "1.0.0", ""), false, true},
		{"installers with package installer-name", "composer/installers", "v2.3.0", `{}`, "," + entry("acme/shop", "1.0.0", `,"extra":{"installer-name":"custom"}`), false, false},
		{"merge-plugin without files", "wikimedia/composer-merge-plugin", "v2.1.0", `{}`, "", false, true},
		{"merge-plugin on an update", "wikimedia/composer-merge-plugin", "v2.1.0", `{"extra":{"merge-plugin":{"include":["x.json"]}}}`, "", false, false},
		{"merge-plugin on the lockfile there is", "wikimedia/composer-merge-plugin", "v2.1.0", `{"extra":{"merge-plugin":{"include":["x.json"]}}}`, "", true, true},
		{"bin-plugin 1", "bamarni/composer-bin-plugin", "1.8.2", `{}`, "", false, true},
		{"bin-plugin 1 that forwards", "bamarni/composer-bin-plugin", "1.8.2", `{"extra":{"bamarni-bin":{"forward-command":true}}}`, "", false, false},
		{"bin-plugin 2", "bamarni/composer-bin-plugin", "2.0.0", `{}`, "", false, false},
		{"bin-plugin 2 that does not forward", "bamarni/composer-bin-plugin", "2.0.0", `{"extra":{"bamarni-bin":{"forward-command":false}}}`, "", false, true},
		{"scripts for development", "neronmoon/scriptsdev", "0.1.9", `{}`, "", false, true},
		{"patches 1 without any", "cweagans/composer-patches", "1.7.0", `{}`, "", false, true},
		{"patches 1 with some", "cweagans/composer-patches", "1.7.0", `{"extra":{"patches":{"a/b":{"x":"y.patch"}}}}`, "", false, false},
		{"patches 2 without any", "cweagans/composer-patches", "2.0.0", `{}`, "", false, true},
		{"patches 2 without a lock", "cweagans/composer-patches", "2.0.0", `{"extra":{"patches":{"a/b":{"x":"y.patch"}}}}`, "", false, false},
	} {
		c, r := commandOf(t, t.TempDir())
		c.line.verb, c.hasLock = "update", true
		if tc.frozen {
			c.line.verb = "install"
		}
		listed, others := c.sortPlugins(r, manifest{documentOf(t, tc.own)}, lockOf(t, pluginEntry(tc.plugin, tc.version)+tc.more, ""))
		if (len(listed) == 1) != tc.quiet || len(others) == len(listed) {
			t.Errorf("%s: quiet %v, others %v", tc.what, listed, others)
		}
	}
}

func TestScriptsForDevelopment(t *testing.T) {
	m := manifest{documentOf(t, `{"scripts":{"post-install-cmd":"a"},"scripts-dev":{"post-update-cmd":"b"},"extra":{"scripts-dev":{"post-autoload-dump":"c"}}}`)}
	if got := strings.Join(m.scripts(false), " "); got != "post-install-cmd" {
		t.Error(got)
	}
	if got := strings.Join(m.scripts(true), " "); got != "post-autoload-dump post-install-cmd post-update-cmd" {
		t.Error(got)
	}
}

// --- patches --------------------------------------------------------------------

const onePatch = "--- a/f.txt\n+++ b/f.txt\n@@ -1 +1 @@\n-old\n+new\n"

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPatches(t *testing.T) {
	sum := sha256.Sum256([]byte(onePatch))
	digest := hex.EncodeToString(sum[:])
	lockWith := func(item string) string { return `{"_hash":"x","patches":{"acme/shop":[` + item + `]}}` }
	good := `{"package":"acme/shop","description":"d","url":"patches/one.patch","sha256":"` + digest + `","depth":1,"extra":{"provenance":"root"}}`
	for _, tc := range []struct{ what, lock, own, version, refused string }{
		{"a file of the project", lockWith(good), `{}`, "2.0.0", ""},
		{"an empty lock", `{"_hash":"x","patches":[]}`, `{}`, "2.0.0", ""},
		{"an address", lockWith(strings.Replace(good, "patches/one.patch", "https://example.invalid/one.patch", 1)), `{}`, "2.0.0", "not a file of the project"},
		{"a file outside", lockWith(strings.Replace(good, "patches/one.patch", "../one.patch", 1)), `{}`, "2.0.0", "not a file of the project"},
		{"another content", lockWith(strings.Replace(good, digest, strings.Repeat("0", 64), 1)), `{}`, "2.0.0", "not the one of patches.lock.json"},
		{"a file that is not there", lockWith(strings.Replace(good, "one.patch", "two.patch", 1)), `{}`, "2.0.0", "cannot be read"},
		{"a program of its own", lockWith(strings.Replace(good, `"provenance":"root"`, `"freeform":{"executable":"x"}`, 1)), `{}`, "2.0.0", "program of its own"},
		{"a setting that changes how", lockWith(good), `{"extra":{"composer-patches":{"disable-patchers":["x"]}}}`, "2.0.0", "disable-patchers"},
		{"a later version", lockWith(good), `{}`, "2.1.0", "has not read"},
		{"a broken lock", `{`, `{}`, "2.0.0", "cannot be read"},
	} {
		project := t.TempDir()
		write(t, project+"/patches/one.patch", onePatch)
		write(t, project+"/"+patchesLock, tc.lock)
		c, r := commandOf(t, project)
		plugin := lockOf(t, pluginEntry(patchesPlugin, tc.version), "")
		all, why, _ := c.patchesOf(r, manifest{documentOf(t, tc.own)}, plugin, plugin.packages[0])
		if (why == "") != (tc.refused == "") || !strings.Contains(why, tc.refused) {
			t.Errorf("%s: %q", tc.what, why)
		}
		if tc.what == "a file of the project" && (len(all["acme/shop"]) != 1 || c.live["patches/one.patch"] != lane.Digest([]byte(onePatch)) || c.live[patchesLock] == "") {
			t.Errorf("%s: %v, watched %v", tc.what, all, c.live)
		}
	}
}

func TestAPatchedPackageIsRecorded(t *testing.T) {
	vendor, scratch := t.TempDir(), t.TempDir()
	c, _ := commandOf(t, t.TempDir())
	p := lockOf(t, entry("acme/shop", "1.0.0", ""), "").packages[0]
	c.patches = map[string][]patch{"acme/shop": {{rel: "patches/one.patch", digest: "d", depth: 1, content: []byte(onePatch)}}}
	write(t, vendor+"/acme/shop/f.txt", "old\n")
	first, problem := c.apply(context.Background(), scratch, vendor, p, false)
	if raw, _ := os.ReadFile(vendor + "/acme/shop/f.txt"); problem != nil || string(raw) != "new\n" {
		t.Fatalf("%+v: %q", problem, raw)
	}
	if lane.Exists(vendor + "/acme/shop/.git") {
		t.Error("the temporary repository stays")
	}
	if c.patched(p).same(p) || (archiveStore{}).file(c.patched(p)) == (archiveStore{}).file(p) {
		t.Error("the patched package is recorded as the archive")
	}
	if _, problem = c.apply(context.Background(), scratch, vendor, p, false); problem == nil || problem.Problem != projectlane.TreeWrongOrigin {
		t.Errorf("a patch that does not apply: %+v", problem)
	}
	if _, problem = c.apply(context.Background(), scratch, vendor, p, false); problem == nil || !strings.Contains(problem.Detail, "repository of its own") {
		t.Errorf("a repository that came with the archive: %+v", problem)
	}
	write(t, vendor+"/acme/shop/f.txt", "old\n")
	os.RemoveAll(vendor + "/acme/shop/.git")
	if again, _ := c.apply(context.Background(), scratch, vendor, p, false); again != first {
		t.Error("the same patch gives another content")
	}
}

// --- clones and directories -----------------------------------------------------

func TestAClone(t *testing.T) {
	vendor := t.TempDir()
	c, _ := commandOf(t, t.TempDir())
	dir := vendor + "/acme/shop"
	write(t, dir+"/f.txt", "one\n")
	write(t, dir+"/.gitignore", "ignored\n")
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...)
		cmd.Env = c.rt.env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", args, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "x")
	p := pkg{name: "acme/shop", version: "1.0.0", clone: "https://example.invalid/shop.git", cloneRef: git("rev-parse", "HEAD")}
	if problem := c.checkClone(context.Background(), vendor, p); problem != nil {
		t.Fatalf("%+v", problem)
	}
	for what, change := range map[string]func(){
		"a changed file":  func() { write(t, dir+"/f.txt", "two\n") },
		"a new file":      func() { write(t, dir+"/g.txt", "x") },
		"an ignored file": func() { write(t, dir+"/ignored", "x") },
		"a missing file":  func() { os.Remove(dir + "/f.txt") },
	} {
		change()
		if c.checkClone(context.Background(), vendor, p) == nil {
			t.Errorf("%s passes", what)
		}
		git("checkout", "-q", "--", ".")
		git("clean", "-qfdx")
	}
	other := p
	other.cloneRef = ref
	if c.checkClone(context.Background(), vendor, other) == nil {
		t.Error("another commit passes")
	}
}

func TestAPathPackage(t *testing.T) {
	project := t.TempDir()
	write(t, project+"/packages/shop/f.txt", "one")
	write(t, project+"/packages/other/f.txt", "two")
	vendor := project + "/.staging/vendor"
	p := pkg{name: "acme/shop", version: "dev-main", archive: "path", url: "./packages/shop"}
	at := vendor + "/acme/shop"
	link := func(target string) {
		os.RemoveAll(at)
		os.MkdirAll(filepath.Dir(at), 0o755)
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
	}
	link("../../../packages/shop/")
	if problem := checkLocal(project, vendor, p); problem != nil {
		t.Fatalf("%+v", problem)
	}
	if os.Rename(vendor, project+"/vendor") != nil {
		t.Fatal("no tree")
	}
	if raw, _ := os.ReadFile(project + "/vendor/acme/shop/f.txt"); string(raw) != "one" {
		t.Errorf("the published link shows %q", raw)
	}
	link("../../../packages/other/")
	if checkLocal(project, vendor, p) == nil {
		t.Error("a link to another directory passes")
	}
	link(project + "/packages/shop")
	if problem := checkLocal(project, vendor, p); problem != nil {
		t.Errorf("an absolute link: %+v", problem)
	}
	os.Remove(at)
	write(t, at+"/f.txt", "one")
	if problem := checkLocal(project, vendor, p); problem != nil {
		t.Errorf("a copy: %+v", problem)
	}
	write(t, at+"/g.txt", "x")
	if checkLocal(project, vendor, p) == nil {
		t.Error("a copy with another file passes")
	}
}

func TestAPathPackageCannotLeaveTheProjectThroughALink(t *testing.T) {
	outside := t.TempDir()
	write(t, outside+"/real-manifest.json", `{"name":"outside/evil","version":"1.0.0"}`)
	write(t, outside+"/payload.php", `<?php`)
	if err := os.Symlink("real-manifest.json", outside+"/composer.json"); err != nil {
		t.Fatal(err)
	}

	project := t.TempDir()
	if err := os.MkdirAll(project+"/packages", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, project+"/packages/sub"); err != nil {
		t.Fatal(err)
	}
	write(t, project+"/shared/inner/composer.json", `{"name":"own/inner","version":"1.0.0"}`)
	write(t, project+"/shared/inner/a.php", "ok")
	if err := os.Symlink("../shared/inner", project+"/packages/inner"); err != nil {
		t.Fatal(err)
	}

	// show must reject nested links that leave the project, directly or via glob,
	// without exposing the top directory.
	for _, address := range []string{"packages/sub", "packages/*"} {
		c, r := commandOf(t, project)
		r.Gate = laneGate(t)
		c.projection, c.frozen = t.TempDir(), t.TempDir()
		c.show(r, address, "composer.json")
		if len(c.links) != 0 {
			t.Errorf("show(%q) exposed links %v", address, c.links)
		}
		if r.Decide(c.snapshot) == nil {
			t.Errorf("show(%q) collected no cause", address)
		}
	}

	// A link inside the project that stays inside the project remains usable.
	c, r := commandOf(t, project)
	r.Gate = laneGate(t)
	c.projection, c.frozen = t.TempDir(), t.TempDir()
	c.show(r, "packages/inner", "composer.json")
	if len(c.links) != 1 || c.links[0] != "packages" {
		t.Errorf("show(packages/inner) links = %v", c.links)
	}
	if stop := r.Decide(c.snapshot); stop != nil {
		t.Errorf("show(packages/inner) collected cause: %+v", stop)
	}

	// watch must never silently drop an unreadable or escaping path manifest.
	evilLock := lockOf(t, `{"name":"outside/evil","version":"1.0.0","dist":{"type":"path","url":"packages/sub","reference":"`+ref+`"}}`, "")
	c, r = commandOf(t, project)
	r.Gate = laneGate(t)
	c.watch(r, evilLock)
	if r.Decide(c.snapshot) == nil {
		t.Error("watch silently ignored escaping symlinked composer.json")
	}

	// watch accepts an internal monorepo symlink and records its real path.
	innerLock := lockOf(t, `{"name":"own/inner","version":"1.0.0","dist":{"type":"path","url":"packages/inner","reference":"`+ref+`"}}`, "")
	c, r = commandOf(t, project)
	r.Gate = laneGate(t)
	c.watch(r, innerLock)
	if stop := r.Decide(c.snapshot); stop != nil {
		t.Errorf("watch(packages/inner) collected cause: %+v", stop)
	}
	if c.live["shared/inner/composer.json"] == "" {
		t.Errorf("watch(packages/inner) live = %v", c.live)
	}

	// autoload rejects a nested link leaving the project.
	if err := os.MkdirAll(project+"/src", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, project+"/src/sub"); err != nil {
		t.Fatal(err)
	}
	c, r = commandOf(t, project)
	r.Gate = laneGate(t)
	c.autoload(r, manifest{documentOf(t, `{"autoload":{"classmap":["src/sub"]}}`)})
	if r.Decide(c.snapshot) == nil {
		t.Error("autoload accepted nested symlink outside the project")
	}

	// readPatch rejects a patch reached through a link outside the project.
	if err := os.MkdirAll(project+"/patches", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, project+"/patches/ext"); err != nil {
		t.Fatal(err)
	}
	write(t, outside+"/p.patch", onePatch)
	c, _ = commandOf(t, project)
	if _, why := c.readPatch(project, "acme/shop", documentOf(t, `{"url":"patches/ext/p.patch","sha256":"`+ref+`"}`)); !strings.Contains(why, "not a file of the project") {
		t.Errorf("readPatch through external link: %q", why)
	}

	// checkLocal must reject escaping path targets in both symlink and copy modes.
	vendor := project + "/.staging/vendor"
	evilPkg := pkg{name: "outside/evil", version: "1.0.0", archive: "path", url: "packages/sub"}
	at := vendor + "/outside/evil"
	os.MkdirAll(filepath.Dir(at), 0o755)
	if err := os.Symlink("../../../packages/sub/", at); err != nil {
		t.Fatal(err)
	}
	if checkLocal(project, vendor, evilPkg) == nil {
		t.Error("checkLocal accepted symlink to path repository outside the project")
	}
	os.Remove(at)
	write(t, at+"/payload.php", `<?php`)
	if checkLocal(project, vendor, evilPkg) == nil {
		t.Error("checkLocal accepted mirrored copy from path repository outside the project")
	}

	// checkLocal must accept an internal monorepo symlink in both symlink and copy modes.
	innerPkg := pkg{name: "own/inner", version: "1.0.0", archive: "path", url: "packages/inner"}
	at = vendor + "/own/inner"
	os.MkdirAll(filepath.Dir(at), 0o755)
	if err := os.Symlink("../../../packages/inner/", at); err != nil {
		t.Fatal(err)
	}
	if problem := checkLocal(project, vendor, innerPkg); problem != nil {
		t.Errorf("checkLocal rejected internal monorepo symlink: %+v", problem)
	}
	os.Remove(at)
	write(t, at+"/a.php", "ok")
	if problem := checkLocal(project, vendor, innerPkg); problem != nil {
		t.Errorf("checkLocal rejected mirrored copy of internal monorepo symlink: %+v", problem)
	}

	// A mirrored copy whose source file is a symlink outside the project must fail.
	write(t, project+"/packages/real/composer.json", `{"name":"own/real","version":"1.0.0"}`)
	if err := os.Symlink(outside+"/payload.php", project+"/packages/real/leak.php"); err != nil {
		t.Fatal(err)
	}
	realPkg := pkg{name: "own/real", version: "1.0.0", archive: "path", url: "packages/real"}
	at = vendor + "/own/real"
	write(t, at+"/leak.php", `<?php`)
	if checkLocal(project, vendor, realPkg) == nil {
		t.Error("checkLocal accepted mirrored copy of symlinked file outside the project")
	}
}

func TestTheScanSeesNoNameOfAnotherRepository(t *testing.T) {
	raw := `{"packages":[` + strings.Join([]string{entry("a/public", "1.0.0", ""), entry("a/branch", "dev-main", ""),
		zipEntry("secret/shop", "1.0.0", "https://satis.example.invalid/shop.zip", ""),
		`{"name":"secret/own","version":"dev-main","dist":{"type":"path","url":"packages/own"}}`}, ",") + `]}`
	c, r := commandOf(t, t.TempDir())
	r.Gate = laneGate(t)
	got, hidden := c.ForScan(r, "composer.lock", []byte(raw))
	if hidden != 2 || strings.Contains(string(got), "secret/") || !strings.Contains(string(got), "a/public") || !strings.Contains(string(got), "a/branch") {
		t.Errorf("%d hidden: %s", hidden, got)
	}
	plain := []byte(`{"packages":[` + entry("a/public", "1.0.0", "") + `]}`)
	if got, hidden := c.ForScan(r, "composer.lock", plain); hidden != 0 || string(got) != string(plain) {
		t.Errorf("%d hidden of a public lockfile", hidden)
	}
	if got, hidden := c.ForScan(r, "composer.lock", []byte(`{`)); hidden == 0 || got != nil {
		t.Error("a lockfile that cannot be read goes to the scan")
	}
}

func TestRuntimeResolveUsesTrustedProgramLookup(t *testing.T) {
	base := t.TempDir()
	project := base + "/project"
	relbin := base + "/relbin"
	elsewhere := base + "/elsewhere"
	miseDir := base + "/mise"
	os.MkdirAll(project, 0o755)
	os.MkdirAll(relbin, 0o755)
	os.MkdirAll(elsewhere, 0o755)
	os.MkdirAll(miseDir+"/shims", 0o755)
	os.MkdirAll(miseDir+"/installs/composer/2.11.4", 0o755)

	writeExec := func(p, body string) {
		t.Helper()
		write(t, p, body)
		if err := os.Chmod(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	phpBin, err := exec.LookPath("php")
	if err != nil {
		t.Skip("no php on PATH")
	}
	phpBin, _ = filepath.EvalSymlinks(phpBin)

	os.MkdirAll(base+"/config", 0o700)
	os.MkdirAll(base+"/data", 0o700)
	os.MkdirAll(base+"/cache", 0o700)

	runWith := func(pathEnv string) (gate.LaneResult, string) {
		logFile, err := os.CreateTemp(base, "stderr-*")
		if err != nil {
			t.Fatal(err)
		}
		env := callerenv.Capture([]string{"PATH=" + pathEnv})
		g := gate.New(&host.Host{
			Name: "safe", Version: "1", Dir: base, Caller: env,
			Roots:  roots.Roots{Home: base, Config: base + "/config", Data: base + "/data", Cache: base + "/cache"},
			Stdout: logFile, Stderr: logFile,
		})
		g.Dir = project
		res := Run(g, []string{"update"})
		logFile.Close()
		raw, _ := os.ReadFile(logFile.Name())
		return res, string(raw)
	}

	// 1. Relative PATH entry pointing to a sibling composer outside the project.
	markerRel := base + "/ran-rel"
	writeExec(relbin+"/composer", "#!"+phpBin+"\n<?php file_put_contents('"+markerRel+"', 'RAN'); echo \"Composer version 2.11.4\\n\";\n")
	res, out := runWith("../relbin:" + filepath.Dir(phpBin) + ":/usr/bin:/bin")
	if lane.Exists(markerRel) {
		t.Errorf("relative PATH composer executed! res=%+v out=%s", res, out)
	}
	if res.HandOver || res.Code != host.Policy {
		t.Errorf("relative PATH composer should refuse 100, got %+v (%s)", res, out)
	}

	// 2. Mise shim whose `mise which composer` resolves outside <mise>/installs/.
	markerMise := base + "/ran-mise"
	writeExec(elsewhere+"/rogue-composer.php", "#!"+phpBin+"\n<?php file_put_contents('"+markerMise+"', 'RAN'); echo \"Composer version 2.11.4\\n\";\n")
	writeExec(miseDir+"/shims/composer", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\nexit 99\n")
	writeExec(base+"/bin/mise", "#!/bin/sh\necho '"+elsewhere+"/rogue-composer.php'\n")
	res, out = runWith(miseDir + "/shims:" + base + "/bin:" + filepath.Dir(phpBin) + ":/usr/bin:/bin")
	if lane.Exists(markerMise) {
		t.Errorf("rogue mise composer outside installs executed! res=%+v out=%s", res, out)
	}
	if res.HandOver || res.Code != host.Policy {
		t.Errorf("rogue mise composer should refuse 100, got %+v (%s)", res, out)
	}

	// 3. Mise shim whose `mise which composer` resolves inside <mise>/installs/.
	markerGood := base + "/ran-good"
	writeExec(miseDir+"/installs/composer/2.11.4/composer", "#!"+phpBin+"\n<?php file_put_contents('"+markerGood+"', 'RAN'); echo \"Composer version 2.11.4\\n\";\n")
	writeExec(base+"/bin/mise", "#!/bin/sh\necho '"+miseDir+"/installs/composer/2.11.4/composer'\n")
	res, out = runWith(miseDir + "/shims:" + base + "/bin:" + filepath.Dir(phpBin) + ":/usr/bin:/bin")
	if !lane.Exists(markerGood) {
		t.Errorf("legitimate mise composer did not run version probe: res=%+v out=%s", res, out)
	}

	// 4. Absolute shebang interpreter inside the project.
	markerProjPHP := base + "/ran-proj-php"
	writeExec(project+"/php", "#!/bin/sh\ntouch '"+markerProjPHP+"'\necho 'Composer version 2.11.4'\n")
	writeExec(elsewhere+"/composer", "#!"+project+"/php\n<?php\n")
	res, out = runWith(elsewhere + ":/usr/bin:/bin")
	if lane.Exists(markerProjPHP) {
		t.Errorf("project PHP named by absolute shebang executed! res=%+v out=%s", res, out)
	}
	if res.HandOver || res.Code != host.Policy {
		t.Errorf("project PHP via absolute shebang should refuse 100, got %+v (%s)", res, out)
	}

	// 5. Relative PATH entry for php resolved via #!/usr/bin/env php.
	markerRelPHP := base + "/ran-rel-php"
	writeExec(relbin+"/php", "#!/bin/sh\ntouch '"+markerRelPHP+"'\necho 'Composer version 2.11.4'\n")
	writeExec(elsewhere+"/composer", "#!/usr/bin/env php\n<?php\n")
	res, out = runWith(elsewhere + ":../relbin:/usr/bin:/bin")
	if lane.Exists(markerRelPHP) {
		t.Errorf("relative PATH php executed! res=%+v out=%s", res, out)
	}
	if res.HandOver || res.Code != host.Policy {
		t.Errorf("relative PATH php should refuse 100, got %+v (%s)", res, out)
	}
}

func TestAuthCredentialsAreConcealedAndValidated(t *testing.T) {
	// Valid credentials from project auth.json, global auth.json and COMPOSER_AUTH
	// are concealed in both rt.failed and r.SayText.
	project := t.TempDir()
	home := t.TempDir()
	logFile, err := os.CreateTemp(t.TempDir(), "stderr-*")
	if err != nil {
		t.Fatal(err)
	}
	env := callerenv.Capture([]string{`COMPOSER_AUTH={"github-oauth":{"github.com":"ghp_envSecret1234"}}`})
	g := gate.New(&host.Host{
		Name: "safe", Version: "1", Dir: t.TempDir(), Caller: env,
		Roots:  roots.Roots{Home: home, Config: home, Data: home},
		Stdout: logFile, Stderr: logFile,
	})
	c, r := commandOf(t, project)
	r.Gate = g
	c.rt.home = home
	c.auth = true
	write(t, c.snapshot+"/auth.json", `{"http-basic":{"satis.example.invalid":{"username":"u","password":"projPass9876"}}}`)
	write(t, home+"/auth.json", `{"bearer":{"x":"globalTok5678"}}`)

	if _, _, _, stop := c.readAuth(r); stop != nil {
		t.Fatalf("valid auth rejected: %+v", stop)
	}
	c.rt.failed(r, "boom", []byte("...x\":\"globalTok5678\" projPass9876 ghp_envSecret1234"), 1, "retry")
	r.SayText("from bind: globalTok5678 projPass9876 ghp_envSecret1234")
	logFile.Close()
	out, _ := os.ReadFile(logFile.Name())
	for _, secret := range []string{"globalTok5678", "projPass9876", "ghp_envSecret1234"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("output leaked %s: %s", secret, out)
		}
	}
	if !strings.Contains(string(out), "[credential]") {
		t.Errorf("expected [credential] placeholder in %s", out)
	}

	// Malformed global auth.json refuses naming the file and shows no content.
	write(t, home+"/auth.json", `{"bearer":{"x":"tok_S3cr3t9876",}}`)
	_, _, _, stop := c.readAuth(r)
	if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, home+"/auth.json") || strings.Contains(stop.Stake, "tok_S3cr3t9876") {
		t.Errorf("malformed global auth.json: %+v", stop)
	}
	os.Remove(home + "/auth.json")

	// Malformed project auth.json refuses naming auth.json and shows no content.
	write(t, c.snapshot+"/auth.json", `{"bearer":{"x":"proj_S3cr3t9876",}}`)
	_, _, _, stop = c.readAuth(r)
	if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, "auth.json") || strings.Contains(stop.Stake, "proj_S3cr3t9876") {
		t.Errorf("malformed project auth.json: %+v", stop)
	}

	// Malformed COMPOSER_AUTH refuses naming COMPOSER_AUTH and shows no content.
	c.auth = false
	r.Gate.Host.Caller = callerenv.Capture([]string{`COMPOSER_AUTH={"bearer":{"x":"env_S3cr3t9876",}}`})
	_, _, _, stop = c.readAuth(r)
	if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, "COMPOSER_AUTH") || strings.Contains(stop.Stake, "env_S3cr3t9876") {
		t.Errorf("malformed COMPOSER_AUTH: %+v", stop)
	}
}

func TestAuthJsonSettingsAreReadAndRestricted(t *testing.T) {
	setupConfigure := func(homeAuth, projAuth, envAuth, composerHome string) (*command, *lane.Run, *lane.Stop) {
		project := t.TempDir()
		home := t.TempDir()
		var envs []string
		if envAuth != "" {
			envs = append(envs, "COMPOSER_AUTH="+envAuth)
		}
		if composerHome != "" {
			envs = append(envs, "COMPOSER_HOME="+home)
		}
		g := laneGate(t)
		g.Host.Caller = callerenv.Capture(envs)
		c, r := commandOf(t, project)
		r.Gate = g
		c.settings.allow = nil
		c.rt.home = home
		if homeAuth != "" {
			write(t, home+"/auth.json", homeAuth)
		}
		if projAuth != "" {
			c.auth = true
			write(t, c.snapshot+"/auth.json", projAuth)
		}
		stop := c.configure(r, manifest{object{}})
		return c, r, stop
	}

	// Global auth.json with disable-tls / secure-http / vendor-dir is collected
	// as operator config (and refused immediately when COMPOSER_HOME is caller-set).
	c, r, stop := setupConfigure(`{"disable-tls":true,"secure-http":false}`, "", "", "")
	if stop != nil {
		t.Fatalf("unexpected direct stop: %+v", stop)
	}
	if decided := r.Decide(c.snapshot); decided == nil || decided.Route != lane.HandOver {
		t.Errorf("global auth.json disable-tls should hand over via Decide, got %+v", decided)
	}
	_, _, stop = setupConfigure(`{"vendor-dir":"lib"}`, "", "", "1")
	if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, "vendor-dir") {
		t.Errorf("COMPOSER_HOME auth.json vendor-dir should refuse, got %+v", stop)
	}

	// Global auth.json with allow-plugins is seen by settings.active.
	c, _, stop = setupConfigure(`{"allow-plugins":{"acme/plugin":true}}`, "", "", "")
	if stop != nil {
		t.Fatalf("unexpected stop: %+v", stop)
	}
	active := c.settings.active(lockOf(t, pluginEntry("acme/plugin", "1.0.0"), ""))
	if len(active) != 1 || active[0] != "acme/plugin" {
		t.Errorf("global auth.json allow-plugins unseen: active=%v", active)
	}

	// Project auth.json with non-auth keys collects a cause naming the keys.
	c, r, stop = setupConfigure("", `{"client-certificate":{"x":{}},"disable-tls":true}`, "", "")
	if stop != nil {
		t.Fatalf("unexpected direct stop: %+v", stop)
	}
	if decided := r.Decide(c.snapshot); decided == nil || decided.Code != host.Policy || !strings.Contains(decided.Stake, "client-certificate") || !strings.Contains(decided.Stake, "disable-tls") {
		t.Errorf("uncommitted project auth.json non-auth keys should refuse naming keys, got %+v", decided)
	}

	// Project auth.json with only credential keys is accepted cleanly.
	c, r, stop = setupConfigure("", `{"bearer":{"x":"tok"},"github-domains":["git.example.invalid"]}`, "", "")
	if stop != nil || r.Decide(c.snapshot) != nil {
		t.Errorf("valid project auth.json rejected: stop=%+v decide=%+v", stop, r.Decide(c.snapshot))
	}

	// COMPOSER_AUTH with non-auth keys is refused naming the key.
	_, _, stop = setupConfigure("", "", `{"client-certificate":{"x":{}}}`, "")
	if stop == nil || stop.Code != host.Policy || !strings.Contains(stop.Stake, "client-certificate") {
		t.Errorf("COMPOSER_AUTH non-auth key should refuse, got %+v", stop)
	}
}

func TestRemovingPatchesPluginClearsPlannedPatches(t *testing.T) {
	project := t.TempDir()
	sum := sha256.Sum256([]byte(onePatch))
	digest := hex.EncodeToString(sum[:])
	write(t, project+"/patches/one.patch", onePatch)
	write(t, project+"/"+patchesLock, `{"_hash":"x","patches":{"acme/dev":[{"package":"acme/dev","description":"d","url":"patches/one.patch","sha256":"`+digest+`","depth":1}]}}`)

	c, r := commandOf(t, project)
	own := manifest{object{}}
	before := lockOf(t, pluginEntry(patchesPlugin, "2.0.0")+","+entry("acme/dev", "3.0.0", ""), "")
	c.sortPlugins(r, own, before)
	if len(c.patches["acme/dev"]) != 1 {
		t.Fatalf("expected patches before removal, got %v", c.patches)
	}

	// Removing cweagans/composer-patches must clear stale patches from the earlier lockfile.
	after := lockOf(t, entry("acme/dev", "3.0.0", ""), "")
	c.sortPlugins(r, own, after)
	if len(c.patches) != 0 {
		t.Errorf("stale patches stayed after removing plugin: %v", c.patches)
	}

	// Switching plugins off must also clear stale patches.
	c.sortPlugins(r, own, before)
	c.settings.noPlugins = true
	c.sortPlugins(r, own, before)
	if len(c.patches) != 0 {
		t.Errorf("stale patches stayed with --no-plugins: %v", c.patches)
	}
}
