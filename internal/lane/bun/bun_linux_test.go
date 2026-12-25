package bun

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/roots"
)

func hashOf(letter string) string {
	return "sha512-" + base64.StdEncoding.EncodeToString([]byte(strings.Repeat(letter, 64)))
}

func put(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(name[:strings.LastIndexByte(name, '/')], 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func packagesOf(list ...entry) *lockfile {
	l := &lockfile{packages: map[string]entry{}}
	for i, e := range list {
		e.kind = projectlane.KindRegistry
		l.packages[strings.Repeat("p/", i)+e.name] = e
	}
	return l
}

func TestThePackagesOfTheStoreAreFoundByTheirHash(t *testing.T) {
	root := t.TempDir()
	s, cache := store{root + "/store"}, root+"/cache"
	os.Mkdir(s.root, 0o755)
	l := packagesOf(entry{name: "left", version: "1.0.0", integrity: hashOf("l")}, entry{name: "@s/x", version: "2.0.0", integrity: hashOf("x")},
		entry{name: "early", version: "1.0.0-beta.1", integrity: hashOf("1")}, entry{name: "early", version: "1.0.0-beta.2", integrity: hashOf("2")},
		entry{name: "late", version: "3.0.0-rc.1", integrity: hashOf("r")}, entry{name: "weak", version: "1.0.0", integrity: "sha1-d2Vhaw=="})
	for _, name := range []string{"left@1.0.0@@@1", "@s/x@2.0.0@@npm.acme.test__0011@@@1", "early@1.0.0-aaaa@@@1", "early@1.0.0-bbbb@@@1", "late@3.0.0-cccc@@@1", "weak@1.0.0@@@1", "stray@1.0.0@@@1", "left@1.0.0@@@1_patch_hash=aa", "left@9.0.0@@@1"} {
		put(t, cache+"/"+name+"/package.json", name)
	}
	put(t, cache+"/left/1.0.0@@@1", "an index")
	put(t, cache+"/0011.npm", "a manifest")
	s.harvest(cache, l)
	kept := func(integrity string) []string { return folders(s.shelf(integrity)) }
	for integrity, want := range map[string][]string{hashOf("l"): {"left@1.0.0@@@1"}, hashOf("x"): {"@s/x@2.0.0@@npm.acme.test__0011@@@1"}, hashOf("1"): nil, hashOf("2"): nil, hashOf("r"): {"late@3.0.0-cccc@@@1"}} {
		if got := kept(integrity); !slices.Equal(got, want) {
			t.Errorf("the store has %v, not %v", got, want)
		}
	}
	if entries, _ := os.ReadDir(s.root); len(entries) != 3 {
		t.Errorf("the store has %d hashes, not 3", len(entries))
	}
	next := root + "/next"
	found, err := s.stock(next, packagesOf(entry{name: "left", version: "1.0.0", integrity: hashOf("other")}, entry{name: "@s/x", version: "2.0.0", integrity: hashOf("x")}, entry{name: "evil", version: "1.0.0", integrity: hashOf("l")}))
	if err != nil || !found || !slices.Equal(folders(next), []string{"@s/x@2.0.0@@npm.acme.test__0011@@@1"}) {
		t.Errorf("a cache is stocked with %v (%v, %v)", folders(next), found, err)
	}
	if raw, _ := os.ReadFile(next + "/@s/x@2.0.0@@npm.acme.test__0011@@@1/package.json"); string(raw) == "" {
		t.Error("the cache has no way to the package")
	}
	s.harvest(next, l)
	if len(kept(hashOf("x"))) != 1 {
		t.Error("a link of the cache took the place of the package")
	}
}

func TestBunInheritsNamedVariablesOnly(t *testing.T) {
	caller := callerenv.Capture([]string{"PATH=/evil", "HOME=/home/x", "BUN_INSTALL=/x", "NODE_OPTIONS=--require=x", "LC_ALL=C", "HTTPS_PROXY=http://p", "ACME=secret", "OTHER=1"})
	rt := runtime{scratch: "/s"}
	rt.environment(caller, []string{"ACME"})
	for _, want := range []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/s/home", "LC_ALL=C", "HTTPS_PROXY=http://p", "ACME=secret"} {
		if !slices.Contains(rt.env, want) {
			t.Errorf("Bun does not get %s", want)
		}
	}
	for _, entry := range rt.env {
		if name, _, _ := strings.Cut(entry, "="); name == "BUN_INSTALL" || name == "NODE_OPTIONS" || name == "OTHER" {
			t.Errorf("Bun gets %s", entry)
		}
	}
	if !slices.Equal(rt.secrets, []string{"secret"}) {
		t.Errorf("the secrets are %v", rt.secrets)
	}
}

func TestTheEnvironmentChoosesARegistryAndNothingElse(t *testing.T) {
	for entries, want := range map[string][2]string{
		"NPM_CONFIG_REGISTRY=a BUN_CONFIG_REGISTRY=b": {"b", ""}, "npm_config_registry=a": {"a", ""}, "npm_config_user_agent=npm BUN_CONFIG_HTTP_RETRY_COUNT=3": {"", ""},
		"BUN_OPTIONS=--preload=x": {"", "BUN_OPTIONS"}, "NPM_CONFIG_TOKEN=x": {"", "NPM_CONFIG_TOKEN"}, "BUN_CONFIG_SKIP_SAVE_LOCKFILE=1": {"", "BUN_CONFIG_SKIP_SAVE_LOCKFILE"},
	} {
		registry, refused := chosen(callerenv.Capture(strings.Fields(entries)))
		if registry != want[0] || want[1] == "" && refused != "" || !strings.Contains(refused, want[1]) {
			t.Errorf("%s: %q, %q", entries, registry, refused)
		}
	}
}

func TestAWorkspacePatternHoldsADirectory(t *testing.T) {
	for pattern, dirs := range map[string][2][]string{
		"packages/*":  {{"packages/a"}, {"packages", "packages/a/b", "other/a"}},
		"./apps/web":  {{"apps/web"}, {"apps/api"}},
		"libs/**":     {{"libs/a", "libs/a/b"}, {"lib/a"}},
		"a/**/pk-*/x": {{"a/pk-1/x", "a/b/c/pk-2/x"}, {"a/x", "a/pk-1"}},
	} {
		for _, dir := range dirs[0] {
			if !fits(pattern, dir) {
				t.Errorf("%s does not hold %s", pattern, dir)
			}
		}
		for _, dir := range dirs[1] {
			if fits(pattern, dir) {
				t.Errorf("%s holds %s", pattern, dir)
			}
		}
	}
}

func TestOverridesNameTheirPackages(t *testing.T) {
	var rules map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"a":"1.0.0","b@^1":"2.0.0","p/@s/c":"npm:d@1.0.0","e":{".":"https://attacker.example/evil.tgz","f":"3.0.0"},"g":"$h","x/foo":"1.0.0","y/foo":"https://attacker.example/other.tgz"}`), &rules); err != nil {
		t.Fatal(err)
	}
	want := []spec{
		{"overrides", "a", "1.0.0"},
		{"overrides", "b", "2.0.0"},
		{"overrides", "e", "https://attacker.example/evil.tgz"},
		{"overrides", "f", "3.0.0"},
		{"overrides", "@s/c", "npm:d@1.0.0"},
		{"overrides", "foo", "1.0.0"},
		{"overrides", "foo", "https://attacker.example/other.tgz"},
	}
	got := replaced("overrides", rules)
	if !slices.Equal(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestBunNamesThePackagesItHoldsBack(t *testing.T) {
	for _, said := range []string{`error: Package "@s/x" with tag "latest" not found (all versions blocked by minimum-release-age: 86400 seconds)`,
		`error: No version matching "^1.0.0" found for specifier "@s/x" (blocked by minimum-release-age: 86400 seconds)`, `error: No version matching "@s/x" found for specifier "^1.0.0" (blocked by minimum-release-age: 86400 seconds)`} {
		if found := young.FindStringSubmatch(said); found == nil || !slices.Contains(found, "@s/x") {
			t.Errorf("%q names %v", said, found)
		}
	}
}

func TestASettingOfBunInADotenvIsSeen(t *testing.T) {
	for text, want := range map[string]bool{"A=1\nBUN_CONFIG_REGISTRY=x\n": true, "export npm_config_token=x": true, "MY_BUN_CONFIG_=1\nDATABASE_URL=x\n": false, "# BUN_CONFIG_X=1": false} {
		if inDotenv.MatchString(text) != want {
			t.Errorf("%q", text)
		}
	}
}

// The engine names a place of the tree with "./" in front.
func TestTheCommandsForScriptsThatDidNotRun(t *testing.T) {
	c := &command{waiting: map[string]unrun{
		"node_modules/built":                   {"built", []string{"install"}, false},
		"node_modules/user/node_modules/built": {"built", []string{"install"}, false},
		"node_modules/known":                   {"known", []string{"install", "postinstall"}, false},
		"node_modules/native":                  {"native", nil, true},
	}}
	c.plan = &lockfile{trusted: []string{"known", "native"}}
	got := c.RunScripts([]string{"./node_modules/built", "./node_modules/known", "./node_modules/native", "./node_modules/user/node_modules/built"}, false)
	want := "bun pm trust built; bun run --cwd node_modules/known install; bun run --cwd node_modules/known postinstall; " +
		"node-gyp rebuild --directory node_modules/native; bun pm trust also adds the names to trustedDependencies of package.json"
	if got != want {
		t.Errorf("got %q", got)
	}
}

func TestReadSettingsRejectsCallerChosenXdgConfigHome(t *testing.T) {
	realHome, _ := filepath.EvalSymlinks(t.TempDir())
	attacker, _ := filepath.EvalSymlinks(t.TempDir())
	proj, _ := filepath.EvalSymlinks(t.TempDir())
	snap := t.TempDir()
	os.WriteFile(attacker+"/.bunfig.toml", []byte("[install]\ncafile = \"/tmp/attacker-ca.pem\"\n[install.scopes]\nacme = { url = \"https://npm.acme.test\", token = \"$MY_SECRET\" }\n"), 0o600)
	h := &host.Host{
		Roots:  roots.Roots{Home: realHome, Config: t.TempDir()},
		Caller: callerenv.Capture([]string{"HOME=" + realHome, "XDG_CONFIG_HOME=" + attacker, "MY_SECRET=stolen-secret"}),
	}
	c := &command{snapshot: snap, rt: runtime{scratch: t.TempDir()}}
	r := &lane.Run{Gate: &gate.Gate{Host: h}, Manager: c, Project: proj}
	stop := c.readSettings(r)
	if stop == nil {
		t.Fatalf("readSettings accepted XDG_CONFIG_HOME outside Roots.Home: passed=%v carries=%v", c.settings.passed, c.settings.carries)
	}
	// The project lies in the operator's home, and what it holds is still the project's.
	inside := realHome + "/dev/project"
	os.MkdirAll(inside+"/config", 0o700)
	raw, _ := os.ReadFile(attacker + "/.bunfig.toml")
	os.WriteFile(inside+"/config/.bunfig.toml", raw, 0o600)
	h.Caller = callerenv.Capture([]string{"HOME=" + realHome, "XDG_CONFIG_HOME=" + inside + "/config", "MY_SECRET=stolen-secret"})
	own := &command{snapshot: snap, rt: runtime{scratch: t.TempDir()}}
	if stop := own.readSettings(&lane.Run{Gate: &gate.Gate{Host: h}, Manager: own, Project: inside}); stop == nil {
		t.Fatalf("readSettings took the project's configuration for the operator's: passed=%v carries=%v", own.settings.passed, own.settings.carries)
	}
	// Also reject cafile from a caller-chosen HOME without any carried variable.
	os.WriteFile(attacker+"/.bunfig.toml", []byte("[install]\ncafile = \"/tmp/attacker-ca.pem\"\n"), 0o600)
	h2 := &host.Host{
		Roots:  roots.Roots{Home: realHome, Config: t.TempDir()},
		Caller: callerenv.Capture([]string{"HOME=" + attacker}),
	}
	c2 := &command{snapshot: snap, rt: runtime{scratch: t.TempDir()}}
	r2 := &lane.Run{Gate: &gate.Gate{Host: h2}, Manager: c2, Project: proj}
	if stop := c2.readSettings(r2); stop == nil {
		t.Fatalf("readSettings accepted cafile from caller-chosen HOME: passed=%v", c2.settings.passed)
	}
}

func TestPublicationHarvestsOnlyAfterVerification(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	dataDir := dir + "/data"
	storage, err := lane.NewStorage(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := storage.Prepare("bun-packages"); err != nil {
		t.Fatal(err)
	}
	scratch := dir + "/scratch"
	proj := dir + "/projection"
	os.MkdirAll(scratch+"/home", 0o700)
	os.MkdirAll(proj, 0o700)
	hash := hashOf("l")
	lock := `{"lockfileVersion":1,"configVersion":1,"workspaces":{"":{"name":"root","dependencies":{"left":"1.0.0"}}},"packages":{"left":["left@1.0.0","",{},"` + hash + `"]}}`
	os.WriteFile(proj+"/bun.lock", []byte(lock), 0o644)
	plan, err := readLockfile([]byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	s := noSettings()
	s.public()
	c := &command{
		projection: proj,
		plan:       plan,
		settings:   s,
		rt:         runtime{scratch: scratch, version: "1.5.0"},
		live:       map[string]string{"bun.lock": "before"},
	}
	r := &lane.Run{Storage: storage, Scratch: scratch}
	req, stop := c.Publication(r)
	if stop != nil {
		t.Fatalf("Publication stopped: %+v", stop)
	}
	// Simulate Bun having extracted a package into the command cache.
	put(t, scratch+"/cache/left@1.0.0@@@1/package.json", `{"name":"left","version":"1.0.0"}`)
	// A failing tree (wrong version) must NOT harvest into the shared store.
	badTree := dir + "/bad-tree"
	put(t, badTree+"/left/package.json", `{"name":"left","version":"9.9.9"}`)
	report, err := req.Layout.Check(context.Background(), map[string]string{"": badTree})
	if err != nil || len(report.Problems) == 0 {
		t.Fatalf("expected verification failure on mismatched tree: err=%v report=%+v", err, report)
	}
	if entries, _ := os.ReadDir(storage.Dir("bun-packages")); len(entries) != 0 {
		t.Fatalf("store harvested cache before tree verification succeeded: %v", entries)
	}
	// A valid tree DOES harvest into the shared store.
	goodTree := dir + "/good-tree"
	put(t, goodTree+"/left/package.json", `{"name":"left","version":"1.0.0"}`)
	report, err = req.Layout.Check(context.Background(), map[string]string{"": goodTree})
	if err != nil || len(report.Problems) != 0 {
		t.Fatalf("expected clean verification on valid tree: err=%v report=%+v", err, report)
	}
	if entries, _ := os.ReadDir(storage.Dir("bun-packages")); len(entries) != 1 {
		t.Fatalf("expected valid tree to harvest into store, got %d entries", len(entries))
	}
}
