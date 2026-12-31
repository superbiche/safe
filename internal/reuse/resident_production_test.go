package reuse

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeBaseline leaves the receipt a reuse of this very tree would have made.
func writeBaseline(t *testing.T, data, root, kind string, seen Resident) {
	t.Helper()
	path := baselinePath(data+"/install/reuse", root, kind)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(path+".json", baseline{root, seen.LockSHA256, seen.ManifestSHA256, "2026-12-29T13:00:00Z", seen.Files}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".manifest", []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

type edits map[string]string

// with applies edits to a copy of files. "-" removes a file, "->x" links to x.
func (e edits) with(t *testing.T, files map[string]string) string {
	t.Helper()
	files = maps.Clone(files)
	links := map[string]string{}
	for name, text := range e {
		delete(files, name)
		if to, ok := strings.CutPrefix(text, "->"); ok {
			links[name] = to
		} else if text != "-" {
			files[name] = text
		}
	}
	dir := tree(t, files)
	for name, to := range links {
		if err := os.MkdirAll(filepath.Dir(dir+"/"+name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(to, dir+"/"+name); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func observeError(t *testing.T, dir, eco, lockName string, required ...string) string {
	t.Helper()
	lock, err := os.ReadFile(dir + "/" + lockName)
	if err != nil {
		t.Fatal(err)
	}
	got, known, err := ObserveProduction(t.TempDir(), dir, eco, lock, required...)
	if err != nil {
		if got != (Resident{}) || known {
			t.Fatalf("a refusal returned %+v, %v", got, known)
		}
		return err.Error()
	}
	if known || got.Profile != Production {
		t.Fatalf("observed %+v, known %v", got, known)
	}
	return ""
}

const productionComposerLock = `{"packages":[{"name":"acme/lib","version":"1.0.0","bin":["bin/lib"]},{"name":"composer/semver","version":"3.0.0"}],"packages-dev":[{"name":"acme/test","version":"2.0.0","bin":["bin/test"]},{"name":"composer/pcre","version":"3.1.0"}]}`

func composerInventory(rest string) string {
	return `{"packages":[{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib"},{"name":"composer/semver","version":"3.0.0","install-path":"./semver"}` + rest
}

func productionVendor() map[string]string {
	return map[string]string{
		"composer.lock":                     productionComposerLock,
		"vendor/composer/installed.json":    composerInventory(`],"dev":false,"dev-package-names":[]}`),
		"vendor/autoload.php":               "generated",
		"vendor/composer/autoload_real.php": "generated",
		"vendor/composer/semver/file":       "semver",
		"vendor/acme/lib/file":              "lib",
		"vendor/bin/lib":                    "proxy",
	}
}

func TestProductionComposer(t *testing.T) {
	const inventory = "vendor/composer/installed.json"
	for name, tc := range map[string]struct {
		edit edits
		want string
	}{
		"development omitted":  {nil, ""},
		"tool cache":           {edits{"vendor/acme/lib/.cache/x": "x"}, ""},
		"development install":  {edits{inventory: composerInventory(`],"dev":true,"dev-package-names":[]}`)}, "development_packages_installed"},
		"dev not said":         {edits{inventory: composerInventory(`]}`)}, "ambiguous_composer_inventory"},
		"dev null":             {edits{inventory: composerInventory(`],"dev":null}`)}, "ambiguous_composer_inventory"},
		"dev misspelled":       {edits{inventory: composerInventory(`],"Dev":false}`)}, "ambiguous_composer_inventory"},
		"dev twice":            {edits{inventory: composerInventory(`],"dev":true,"dev":false}`)}, "ambiguous_composer_inventory"},
		"dev names":            {edits{inventory: composerInventory(`],"dev":false,"dev-package-names":["acme/test"]}`)}, "development_packages_installed"},
		"listed dev package":   {edits{inventory: composerInventory(`,{"name":"acme/test","version":"2.0.0","install-path":"../acme/test"}],"dev":false}`), "vendor/acme/test/file": "x"}, "installed_inventory_mismatch"},
		"package listed twice": {edits{inventory: composerInventory(`,{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib"}],"dev":false}`)}, "ambiguous_composer_inventory"},
		"unlisted dev package": {edits{"vendor/acme/test/file": "x"}, "extra_vendor_entries"},
		"unlisted in composer": {edits{"vendor/composer/pcre/file": "x"}, "extra_vendor_entries"},
		"dev command":          {edits{"vendor/bin/test": "proxy"}, "development_packages_installed"},
		"dangling dev command": {edits{"vendor/bin/test": "->../acme/test/bin/test"}, "development_packages_installed"},
		"missing production":   {edits{inventory: `{"packages":[{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib"}],"dev":false}`, "vendor/composer/semver/file": "-"}, "installed_inventory_mismatch"},
		"missing bytes":        {edits{"vendor/acme/lib/file": "-", "vendor/acme/lib/": ""}, "unmeasured_target_occurrence"},
		"wrong version":        {edits{inventory: strings.Replace(composerInventory(`],"dev":false}`), "1.0.0", "1.0.1", 1)}, "installed_inventory_mismatch"},
		"link outside":         {edits{"vendor/acme/lib/link": "->/etc/hostname"}, "installed_inventory_mismatch"},
		"in both lock lists":   {edits{"composer.lock": strings.Replace(productionComposerLock, "acme/test", "acme/lib", 1)}, "ambiguous_composer_lockfile"},
		"no dev lock list":     {edits{"composer.lock": `{"packages":[{"name":"acme/lib","version":"1.0.0"},{"name":"composer/semver","version":"3.0.0"}]}`}, "ambiguous_composer_lockfile"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := observeError(t, tc.edit.with(t, productionVendor()), "composer", "composer.lock"); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// app needs lib; lib needs base, an optional native and the bundled inner.
// Development alone needs tool, which has its own copy of base.
const productionNPMLock = `{"name":"app","lockfileVersion":3,"packages":{
"":{"name":"app","dependencies":{"lib":"1"},"devDependencies":{"tool":"1"}},
"node_modules/base":{"version":"1.0.0","resolved":"https://registry.npmjs.org/base/-/base-1.0.0.tgz","integrity":"sha512-base"},
"node_modules/lib":{"version":"1.0.0","resolved":"https://npm.example.org/lib-1.0.0.tgz","integrity":"sha512-lib","dependencies":{"base":"1"},"optionalDependencies":{"native":"1"},"bin":{"lib":"cli.js"}},
"node_modules/native":{"version":"1.0.0","resolved":"https://registry.npmjs.org/native/-/native-1.0.0.tgz","integrity":"sha512-native","optional":true,"dependencies":{"helper":"1"}},
"node_modules/helper":{"version":"1.0.0","resolved":"https://registry.npmjs.org/helper/-/helper-1.0.0.tgz","integrity":"sha512-helper","optional":true},
"node_modules/tool":{"version":"1.0.0","resolved":"https://registry.npmjs.org/tool/-/tool-1.0.0.tgz","integrity":"sha512-tool","dev":true,"dependencies":{"base":"1"},"bin":{"tool":"cli.js"}},
"node_modules/tool/node_modules/base":{"version":"1.0.0","resolved":"https://registry.npmjs.org/base/-/base-1.0.0.tgz","integrity":"sha512-base","dev":true}
}}`

const hiddenNPMLock = "node_modules/.package-lock.json"

// record is the hidden lockfile npm writes for the packages at keys.
func record(t *testing.T, lock string, keys ...string) string {
	t.Helper()
	var doc struct {
		Packages map[string]json.RawMessage `json:"packages"`
	}
	if err := json.Unmarshal([]byte(lock), &doc); err != nil {
		t.Fatal(err)
	}
	kept := map[string]json.RawMessage{}
	for _, key := range keys {
		kept["node_modules/"+key] = doc.Packages["node_modules/"+key]
	}
	raw, err := json.Marshal(map[string]any{"name": "app", "lockfileVersion": 3, "packages": kept})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func manifestOf(name string) string { return `{"name":"` + name + `","version":"1.0.0"}` }

func productionModules(t *testing.T) map[string]string {
	return map[string]string{
		"package-lock.json":                productionNPMLock,
		hiddenNPMLock:                      record(t, productionNPMLock, "base", "lib", "native", "helper"),
		"node_modules/base/package.json":   manifestOf("base"),
		"node_modules/lib/package.json":    manifestOf("lib"),
		"node_modules/lib/cli.js":          "cli",
		"node_modules/native/package.json": manifestOf("native"),
		"node_modules/helper/package.json": manifestOf("helper"),
	}
}

func TestProductionNPM(t *testing.T) {
	noOptional := edits{
		hiddenNPMLock:                      record(t, productionNPMLock, "base", "lib"),
		"node_modules/native/package.json": "-", "node_modules/helper/package.json": "-",
	}
	and := func(base, more edits) edits {
		all := maps.Clone(base)
		maps.Copy(all, more)
		return all
	}
	relock := func(old, new string, keys ...string) edits {
		lock := strings.Replace(productionNPMLock, old, new, 1)
		if lock == productionNPMLock {
			t.Fatalf("%q is not in the lockfile", old)
		}
		return edits{"package-lock.json": lock, hiddenNPMLock: record(t, lock, keys...)}
	}
	all := []string{"base", "lib", "native", "helper"}
	const mismatch, dev, incomplete, layout = "installed_inventory_mismatch", "development_packages_installed", "incomplete_production_packages", "unsupported_npm_layout"
	for name, tc := range map[string]struct {
		edit     edits
		required []string
		want     string
	}{
		"development omitted":    {nil, []string{"node_modules/lib", "node_modules/native"}, ""},
		"lockfile version 2":     {relock(`"lockfileVersion":3`, `"lockfileVersion":2`, all...), nil, ""},
		"lockfile version 1":     {relock(`"lockfileVersion":3`, `"lockfileVersion":1`, all...), nil, layout},
		"declared command":       {edits{"node_modules/.bin/lib": "->../lib/cli.js"}, nil, ""},
		"optional absent":        {noOptional, nil, ""},
		"sibling of the absent":  {noOptional, []string{"node_modules/lib"}, ""},
		"target is the absent":   {noOptional, []string{"node_modules/native"}, "unmeasured_target_occurrence"},
		"target is development":  {nil, []string{"node_modules/tool"}, "unmeasured_target_occurrence"},
		"half an optional":       {edits{hiddenNPMLock: record(t, productionNPMLock, "base", "lib", "native"), "node_modules/helper/package.json": "-"}, nil, incomplete},
		"wrong optional":         {edits{"node_modules/native/package.json": `{"name":"native","version":"2.0.0"}`}, nil, mismatch},
		"missing production":     {edits{hiddenNPMLock: record(t, productionNPMLock, "lib", "native", "helper"), "node_modules/base/package.json": "-"}, nil, mismatch},
		"missing, flagged dev":   {and(relock(`"integrity":"sha512-base"}`, `"integrity":"sha512-base","dev":true}`, "lib", "native", "helper"), edits{"node_modules/base/package.json": "-"}), nil, incomplete},
		"missing, flagged opt":   {and(relock(`"integrity":"sha512-base"}`, `"integrity":"sha512-base","optional":true}`, "lib", "native", "helper"), edits{"node_modules/base/package.json": "-"}), nil, incomplete},
		"development present":    {edits{hiddenNPMLock: record(t, productionNPMLock, append(all, "tool", "tool/node_modules/base")...), "node_modules/tool/package.json": manifestOf("tool"), "node_modules/tool/node_modules/base/package.json": manifestOf("base")}, nil, dev},
		"present, not flagged":   {and(relock(`"integrity":"sha512-tool","dev":true`, `"integrity":"sha512-tool"`, append(all, "tool")...), edits{"node_modules/tool/package.json": manifestOf("tool")}), nil, dev},
		"development command":    {edits{"node_modules/.bin/tool": "->../tool/cli.js"}, nil, mismatch},
		"unknown package":        {edits{"node_modules/other/package.json": manifestOf("other")}, nil, mismatch},
		"wrong name":             {edits{"node_modules/lib/package.json": manifestOf("other")}, nil, mismatch},
		"wrong version":          {edits{"node_modules/lib/package.json": `{"name":"lib","version":"1.0.1"}`}, nil, mismatch},
		"linked package":         {edits{"node_modules/base/package.json": "-", "node_modules/base": "->lib"}, nil, mismatch},
		"link outside":           {edits{"node_modules/lib/link": "->/root/elsewhere"}, nil, mismatch},
		"hidden entry":           {edits{"node_modules/.other/x": "x"}, nil, mismatch},
		"no install record":      {edits{hiddenNPMLock: "-"}, nil, "missing_npm_install_record"},
		"private origin":         {edits{hiddenNPMLock: strings.Replace(record(t, productionNPMLock, all...), "npm.example.org", "registry.npmjs.org", 1)}, nil, mismatch},
		"registry origin":        {edits{hiddenNPMLock: strings.Replace(record(t, productionNPMLock, all...), "npmjs.org/base", "example.org/base", 1)}, nil, mismatch},
		"absent, another origin": {and(noOptional, edits{hiddenNPMLock: strings.Replace(record(t, productionNPMLock, all...), "npmjs.org/native", "example.org/native", 1)}), nil, mismatch},
		"workspace":              {relock(`"node_modules/base":{`, `"node_modules/member":{"resolved":"member","link":true},"member":{"version":"1.0.0"},"node_modules/base":{`, all...), nil, layout},
		"another lockfile":       {edits{"yarn.lock": ""}, nil, "ambiguous_node_lockfiles"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := observeError(t, tc.edit.with(t, productionModules(t)), "npm", "package-lock.json", tc.required...); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestProductionMeasuresBytesAndIgnoresReuseReceipts(t *testing.T) {
	for eco, tc := range map[string]struct {
		files                       map[string]string
		lock, kind, file, cacheFile string
	}{
		"npm":      {productionModules(t), "package-lock.json", "node", "node_modules/lib/cli.js", "node_modules/.cache/x"},
		"composer": {productionVendor(), "composer.lock", "composer", "vendor/acme/lib/file", ""},
	} {
		t.Run(eco, func(t *testing.T) {
			root, data := tree(t, tc.files), t.TempDir()
			look := func() Resident {
				t.Helper()
				got, known, err := ObserveProduction(data, root, eco, []byte(tc.files[tc.lock]))
				if err != nil || known || got.Profile != Production {
					t.Fatalf("observed %+v, known %v, %v", got, known, err)
				}
				return got
			}
			first := look()
			writeBaseline(t, data, root, tc.kind, first)
			if look() != first {
				t.Fatal("the same tree reads differently")
			}
			if tc.cacheFile != "" {
				os.MkdirAll(filepath.Dir(root+"/"+tc.cacheFile), 0o755)
				if err := os.WriteFile(root+"/"+tc.cacheFile, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				if look() != first {
					t.Fatal("a tool cache changed the measurement")
				}
			}
			if err := os.WriteFile(root+"/"+tc.file, []byte("drift"), 0o644); err != nil {
				t.Fatal(err)
			}
			if look().ManifestSHA256 == first.ManifestSHA256 {
				t.Fatal("changed bytes went unnoticed")
			}
			// Another lockfile than the one on disk is no baseline.
			if _, _, err := ObserveProduction(data, root, eco, []byte("{}")); err == nil {
				t.Fatal("another lockfile was accepted")
			}
		})
	}
}
