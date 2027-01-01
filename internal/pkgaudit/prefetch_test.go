package pkgaudit

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func npmLock(entries ...string) string {
	return `{"name":"x","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"x"}` + strings.Join(append([]string{""}, entries...), ",") + `}}`
}

func npmEntry(name, version, address string) string {
	return `"node_modules/` + name + `":{"version":"` + version + `","resolved":"` + address + `","integrity":"sha512-AAAA"}`
}

func npmjs(name, version string) string {
	return npmEntry(name, version, "https://registry.npmjs.org/"+name+"/-/x-"+version+".tgz")
}

func pnpmLock(names ...string) string {
	text := "lockfileVersion: '9.0'\n\npackages:\n"
	for _, name := range names {
		text += "\n  '" + name + "@1.0.0':\n    resolution: {integrity: sha512-x}\n"
	}
	return text
}

func TestOnlyPublicPackagesOfALockfileAreAskedAbout(t *testing.T) {
	const uv = "version = 1\n\n[[package]]\nname = \"Plain.Name\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n\n" +
		"[[package]]\nname = \"inner\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.corp.example/simple\" }\n\n" +
		"[[package]]\nname = \"project\"\nversion = \"1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"corp-tool\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple/\" }\n"
	const poetry = "[[package]]\nname = \"plain\"\nversion = \"1.0\"\n\n[[package]]\nname = \"inner\"\nversion = \"1.0\"\n\n[package.source]\ntype = \"legacy\"\nurl = \"https://pypi.corp.example/simple\"\nreference = \"corp\"\n"
	for name, one := range map[string]struct {
		files map[string]string // the first of the sorted names under p/ that is a lockfile is read
		lock  string
		want  string // the packages, or "error: " and a part of it
	}{
		"npm": {map[string]string{}, npmLock(npmjs("plain", "1.0.0"), npmjs("@corp/registered", "1.0.0"), npmEntry("inner", "1.0.0", "https://npm.corp.example/inner-1.0.0.tgz"),
			npmEntry("git", "1.0.0", "git+ssh://git@git.example/x.git#abc"), `"packages/own":{"name":"own","version":"1.0.0"}`), "plain"},
		"yarn.lock": {nil, "# yarn lockfile v1\n\n\nplain@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/plain/-/plain-1.0.0.tgz#abc\"\n\n" +
			"inner@^1.0.0:\n  version \"1.0.0\"\n  resolved \"https://npm.corp.example/inner-1.0.0.tgz#abc\"\n\n\"@corp/registered@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.npmjs.org/x.tgz\"\n", "plain"},
		"pnpm": {map[string]string{"p/.npmrc": "# mine\n@inner:registry=https://npm.corp.example/\n @open:registry = https://registry.npmjs.org/\n"},
			pnpmLock("@inner/x", "@open/x", "@corp/registered", "plain"), "@open/x plain"},
		"pnpm, settings above": {map[string]string{".npmrc": "@inner:registry=https://npm.corp.example/\n", "p/.npmrc": "@inner:registry=https://registry.npmjs.org/\n"},
			pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, settings at home": {map[string]string{"home/.config/pnpm/rc": "@inner:registry=https://npm.corp.example/\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, a workspace": {map[string]string{"p/pnpm-workspace.yaml": "packages:\n  - 'packages/*'\nregistries:\n  default: https://registry.npmjs.org/\n  '@inner': https://npm.corp.example/\n"},
			pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, URL-keyed workspace registries": {map[string]string{"p/pnpm-workspace.yaml": "registries:\n  https://npm.corp.example/:\n    scopes:\n      - '@inner'\n"},
			pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, namedRegistries scope": {map[string]string{"p/pnpm-workspace.yaml": "namedRegistries:\n  '@inner': https://npm.corp.example/\n"},
			pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, a registry for all": {map[string]string{"p/.npmrc": "registry=https://npm.corp.example/\n@open:registry=https://registry.npmjs.org/\n"},
			pnpmLock("@open/x", "plain"), "@open/x"},
		"pnpm, a registry from the environment": {map[string]string{"p/.npmrc": "registry=${CORP_REGISTRY}\n"}, pnpmLock("plain"), ""},
		"pnpm, unreadable settings":             {map[string]string{"p/pnpm-workspace.yaml": "registries: {\n"}, pnpmLock("plain"), "error: which can name a private registry"},
		"pnpm, yarn classic .yarnrc scope":      {map[string]string{"p/.yarnrc": "registry \"https://registry.yarnpkg.com/\"\n\"@inner:registry\" \"https://npm.corp.example/\"\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, yarn classic .yarnrc default":    {map[string]string{"p/.yarnrc": "registry \"https://npm.corp.example/\"\n"}, pnpmLock("plain"), ""},
		"pnpm, yarn classic ancestor .yarnrc":   {map[string]string{".yarnrc": "\"@inner:registry\" \"https://npm.corp.example/\"\n", "p/.npmrc": "@inner:registry=https://registry.npmjs.org/\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, yarn classic home .yarnrc":       {map[string]string{"home/.yarnrc": "\"@inner:registry\" \"https://npm.corp.example/\"\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, yarn classic scalar colon":       {map[string]string{"p/.yarnrc": "registry: \"https://registry.yarnpkg.com/\"\n\"@inner:registry\": \"https://npm.corp.example/\"\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"pnpm, malformed .yarnrc":               {map[string]string{"p/.yarnrc": "registry \"https://npm.corp.example/\n"}, pnpmLock("plain"), "error: which can name a private registry"},
		"pnpm, malformed .yarnrc equals space":  {map[string]string{"p/.yarnrc": "registry= https://npm.corp.example/\n"}, pnpmLock("plain"), "error: which can name a private registry"},
		"pnpm, empty registry= in .npmrc":       {map[string]string{"p/.npmrc": "registry=\n"}, pnpmLock("plain"), "error: which can name a private registry"},
		"pnpm, unterminated quote in .npmrc":    {map[string]string{"p/.npmrc": "registry=\"https://registry.npmjs.org/\n"}, pnpmLock("plain"), "error: which can name a private registry"},
		"pnpm, empty .npmrc and .yarnrc":        {map[string]string{"p/.npmrc": "# empty\n", "p/.yarnrc": "# empty\n"}, pnpmLock("plain"), "plain"},
		"pnpm, BOM in .yarnrc":                  {map[string]string{"p/.yarnrc": "\xef\xbb\xbf\"@inner:registry\" \"https://npm.corp.example/\"\n"}, pnpmLock("@inner/x", "plain"), "plain"},
		"berry": {map[string]string{"p/.yarnrc.yml": "npmScopes:\n  inner:\n    npmRegistryServer: \"https://npm.corp.example\"\n"},
			"__metadata:\n  version: 8\n\n\"plain@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"plain@npm:1.0.0\"\n  linkType: hard\n\n\"@inner/x@npm:^1.0.0\":\n  version: 1.0.0\n  resolution: \"@inner/x@npm:1.0.0\"\n  linkType: hard\n", "plain"},
		"bun": {map[string]string{"p/bunfig.toml": "[install.scopes]\ninner = { url = \"https://npm.corp.example\", token = \"$TOKEN\" }\n"},
			`{"lockfileVersion":1,"workspaces":{"":{"name":"x"}},"packages":{"plain":["plain@1.0.0","",{},"sha512-x"],"@inner/x":["@inner/x@1.0.0","",{},"sha512-x"],"git":["git@github:a/b#abc",{},"a-b-abc"]}}`, "plain"},
		"uv":              {nil, uv, "plain-name"},
		"poetry":          {nil, poetry, "plain"},
		"npm, unreadable": {nil, `{"lockfileVersion":3}`, "error: packages"},
	} {
		d := newDesk(t)
		d.private("npm", "@corp/*")
		if strings.HasPrefix(name, "uv") {
			d.private("python", "corp-tool")
		}
		for file, text := range one.files {
			d.write(file, text)
		}
		file := map[string]string{"npm": "package-lock.json", "pnp": "pnpm-lock.yaml", "yar": "yarn.lock", "ber": "yarn.lock", "bun": "bun.lock", "uv": "uv.lock", "poe": "poetry.lock"}[name[:min(3, len(name))]]
		view, err := d.privateView()
		if err != nil {
			t.Fatal(err)
		}
		found, read, err := d.lockedPackages(view, d.write("p/"+file, one.lock))
		var got []string
		for _, id := range found {
			got = append(got, id.Name)
		}
		slices.Sort(got)
		if wanted, fails := strings.CutPrefix(one.want, "error: "); fails {
			if err == nil || !strings.Contains(err.Error(), wanted) || len(got) > 0 {
				t.Errorf("%s: %v %v", name, got, err)
			}
		} else if err != nil || !read || strings.Join(got, " ") != one.want {
			t.Errorf("%s: %v %v %v, want %s", name, got, read, err, one.want)
		}
	}

	// Unreadable .npmrc or .yarnrc fails lockedPackages closed (directory triggers EISDIR even as root).
	for _, bad := range []string{"p/.npmrc", ".npmrc", "home/.npmrc", "p/.yarnrc", ".yarnrc", "home/.yarnrc"} {
		d := newDesk(t)
		if err := os.MkdirAll(d.path(bad), 0o755); err != nil {
			t.Fatal(err)
		}
		view, err := d.privateView()
		if err != nil {
			t.Fatal(err)
		}
		found, read, err := d.lockedPackages(view, d.write("p/pnpm-lock.yaml", pnpmLock("plain")))
		if err == nil || !read || len(found) > 0 || !strings.Contains(err.Error(), "which can name a private registry") {
			t.Errorf("unreadable %s: found=%v read=%v err=%v", bad, found, read, err)
		}
	}
}

// prefetches gives the stand-in for Socket's tool a quota beside its answer.
func (d *desk) prefetches(quota, answer string, more ...string) {
	d.t.Helper()
	d.socket(answer, append([]string{`[ "$1" != organization ] || { echo '{"ok":true,"data":{"quota":` + quota + `}}'; exit 0; }`}, more...)...)
	d.write("socket.log", "")
}

func (d *desk) batches() (asked []string) {
	for _, line := range strings.Split(d.read("socket.log"), "\n") {
		if words, ok := strings.CutPrefix(line, "package shallow "); ok {
			asked = append(asked, strings.TrimSuffix(words, " --json"))
		}
	}
	return asked
}

func TestThePrefetchScoresWhatTheLockfilesHold(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.write("config/audit/machines.json", `{"machines":{"here":{"type":"local","scan_root":"`+d.path("dev")+`"}}}`)
	d.write("dev/one/package.json", "{}")
	d.write("dev/one/package-lock.json", npmLock(npmjs("a", "1.0.0"), npmjs("gone", "1.0.0"), npmEntry("inner", "1.0.0", "https://npm.corp.example/inner-1.0.0.tgz")))
	d.write("dev/two/package-lock.json", npmLock(npmjs("a", "1.0.0"), npmjs("b", "1.0.0")))
	d.write("dev/three/package-lock.json", "{")
	d.prefetches("500", rows(row("a", "1.0.0", "0.9", 5), row("b", "1.0.0", "0.5", 5), unknownRow("gone", "1.0.0")))
	prefetch := func(args ...string) (int, string) {
		t.Helper()
		code, out, errOut := d.run(d.Prefetch, args...)
		if out != "" || strings.Contains(errOut, "inner") {
			t.Errorf("%s%s", out, errOut)
		}
		return code, errOut
	}
	code, said := prefetch()
	if code != 0 || !strings.Contains(said, "3 public package(s) in 2 lockfile(s): 0 had a score or none to expect, 2 scored now (100 of today's 300 units used)") ||
		!strings.Contains(said, "not read: "+d.path("dev/three/package-lock.json")) {
		t.Errorf("exit %d, %s", code, said)
	}
	if asked := d.batches(); len(asked) != 1 || len(strings.Fields(asked[0])) != 3 {
		t.Errorf("asked %q", asked)
	}
	// What has a score is not asked about again, nor what Socket does not know.
	d.write("socket.log", "")
	if code, said = prefetch(); code != 0 || len(d.batches()) != 0 || d.socketQuestions() != 0 || !strings.Contains(said, "3 had a score or none to expect, 0 scored now (100 of") {
		t.Errorf("exit %d, asked %q, %s", code, d.batches(), said)
	}
	// A project alone.
	d.write("p/package-lock.json", npmLock(npmjs("c", "1.0.0")))
	d.socket(rows(row("c", "1.0.0", "0.9", 5)), `[ "$1" != organization ] || { echo '{"ok":true,"data":{"quota":300}}'; exit 0; }`)
	if code, said = prefetch(d.path("p")); code != 0 || !strings.Contains(said, "1 public package(s) in 1 lockfile(s)") || !strings.Contains(said, "1 scored now (200 of") {
		t.Errorf("exit %d, %s", code, said)
	}
	// A score that would expire before the run after next is read again, and
	// what Socket did not know is asked again once it is that old.
	d.now = func() time.Time { return noon.Add(6 * 24 * time.Hour) }
	d.prefetches("500", rows())
	prefetch()
	if asked := d.batches(); len(asked) != 1 || asked[0] != "pkg:npm/a@1.0.0 pkg:npm/b@1.0.0" {
		t.Errorf("after 6 days: %q", asked)
	}
	if code, _ = prefetch("--all"); code != 1 {
		t.Errorf("a flag it does not have: exit %d", code)
	}
	if code, _ = prefetch(d.path("nowhere")); code != 1 {
		t.Errorf("a directory that is not there: exit %d", code)
	}
}

func TestThePrefetchStaysWithinItsBudget(t *testing.T) {
	const limited = `echo '{"ok":false,"message":"Socket API error","cause":"Too Many Requests (429)"}'; exit 1`
	for name, one := range map[string]struct {
		config, quota, more string
		calls               int
		want                string
	}{
		"off":                {`{"install":{"socket":{"prefetch_daily_units":0}}}`, "500", "", 0, "(0 of today's 0 units used); 1 wait for the next runs"},
		"less than one call": {`{"install":{"socket":{"prefetch_daily_units":99}}}`, "500", "", 0, "1 wait for the next runs"},
		"no Socket":          {`{"install":{"socket":{"mode":"never"}}}`, "500", "", 0, "install.socket.mode is never"},
		"no cache":           {`{"install":{"socket":{"cache_ttl_days":0}}}`, "500", "", 0, "keeps no score"},
		"another ecosystem":  {`{"install":{"socket":{"ecosystems":["python"]}}}`, "500", "", 0, "0 public package(s)"},
		"the commands' part": {socketOn, "299", "", 0, "299 units are left of the Socket quota, and 200 stay for the commands of this hour"},
		"no quota told":      {socketOn, `"x"`, "", 0, "socket did not say how much quota is left"},
		"rate-limited":       {socketOn, "500", limited, 1, "it stopped, and the next run goes on from there: "},
	} {
		d := newDesk(t)
		d.configure(one.config)
		d.write("p/package-lock.json", npmLock(npmjs("a", "1.0.0")))
		d.prefetches(one.quota, rows(row("a", "1.0.0", "0.9", 5)), one.more)
		code, _, said := d.run(d.Prefetch, d.path("p"))
		if code != 0 || len(d.batches()) != one.calls || !strings.Contains(said, one.want) {
			t.Errorf("%s: exit %d, %d calls, %s", name, code, len(d.batches()), said)
		}
	}
	// The units of a day are counted over its runs, those of a failed call too.
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"prefetch_daily_units":250}}}`)
	d.write("p/package-lock.json", npmLock(npmjs("a", "1.0.0")))
	d.prefetches("500", rows(), limited)
	for range 4 {
		d.run(d.Prefetch, d.path("p"))
	}
	if calls := len(d.batches()); calls != 2 {
		t.Errorf("%d calls for 250 units", calls)
	}
	d.now = func() time.Time { return noon.Add(24 * time.Hour) }
	if d.run(d.Prefetch, d.path("p")); len(d.batches()) != 3 {
		t.Error("the next day has no units of its own")
	}
}

func TestThePrefetchNamesKnownMalware(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.write("p/package-lock.json", npmLock(npmjs("@x/evil", "1.0.0"), npmjs("odd", "1.0.0")))
	d.prefetches("500", rows(row("@x/evil", "1.0.0", "0", 5, batchAlert("malware", "critical", "supplyChainRisk")),
		row("odd", "1.0.0", "0.9", 5, batchAlert("gptMalware", "critical", "supplyChainRisk"))))
	for range 2 { // as long as a lockfile holds it
		code, _, said := d.run(d.Prefetch, d.path("p"))
		if code != exitBlock || strings.Contains(said, "odd@") ||
			!strings.Contains(said, "Socket knows @x/evil@1.0.0 (npm) as malware, and it is locked in "+d.path("p/package-lock.json")+" — https://socket.dev/npm/package/@x/evil/overview/1.0.0") {
			t.Errorf("exit %d, %s", code, said)
		}
	}
}

func TestThePrefetchStartsWithTheProjectsInUse(t *testing.T) {
	d := newDesk(t)
	d.configure(`{"install":{"socket":{"cache_dir":"` + d.path("shared") + `"}}}`)
	d.write("p/old/package-lock.json", npmLock(npmjs("a", "1.0.0"), npmjs("both", "1.0.0"), npmjs("shared", "1.0.0")))
	d.write("p/new/package-lock.json", npmLock(npmjs("z", "1.0.0"), npmjs("both", "1.0.0"), npmjs("mine", "1.0.0")))
	if err := os.Chtimes(d.path("p/old/package-lock.json"), noon, noon.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(d.path("p/new/package-lock.json"), noon, noon); err != nil {
		t.Fatal(err)
	}
	clean, _ := readRow(map[string]any{"score": map[string]any{"overall": json.Number("0.9")}, "alerts": []any{}})
	d.storeScore("npm", "mine", "1.0.0", clean)
	d.storeScore("npm", "shared", "1.0.0", clean)
	// As another machine would have written it: with no note of this one.
	if err := os.Remove(d.path("cache/socket-own/" + cacheIdentity{"npm", "shared", "1.0.0"}.key())); err != nil {
		t.Fatal(err)
	}
	packages, _, _, _, err := d.lockedUnder([]string{d.path("p")})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, one := range d.duePackages(packages, prefetchState{}) {
		names = append(names, one.id.Name)
	}
	if got := strings.Join(names, " "); got != "both z a shared" {
		t.Errorf("asked in the order %q", got)
	}
}

func TestTheDailyPrefetchWaitsAsLongAsAScoreLives(t *testing.T) {
	d := newDesk(t)
	d.configure(socketOn)
	d.write("p/package-lock.json", npmLock(npmjs("gone", "1.0.0")))
	d.prefetches("900", rows(unknownRow("gone", "1.0.0")))
	life := d.scores().life
	for _, one := range []struct {
		age   time.Duration
		calls int
	}{{0, 1}, {sasUnscoredRetry, 1}, {36 * time.Hour, 1}, {life, 1}, {life + time.Second, 2}} {
		d.now = func() time.Time { return noon.Add(one.age) }
		if code, _, said := d.run(d.Prefetch, d.path("p")); code != 0 || len(d.batches()) != one.calls {
			t.Errorf("after %s: exit %d, %d calls, %s", one.age, code, len(d.batches()), said)
		}
	}
}

func TestADamagedPrefetchRecordSaysWhatToCheck(t *testing.T) {
	for _, bad := range []string{
		`{"day":"2026-12-24","units":-1}`,
		`{"day":"2026-12-24","units":100,"sas_units":-1}`,
		`{"day":"2026-12-24","units":100,"sas_units":200}`,
		`{"day":"2026-12-24","units":100,"sas_units":null}`,
		`{"day":"2026-12-24","units":100,"sas_units":"100"}`,
		`{"day":"2026-12-24","units":100,"sas_units":50.5}`,
		`{"day":"2026-12-24","units":100,"sas_units":100,"sas_units":0}`,
		`{"day":"2026-12-23","units":100,"sas_units":200}`,
	} {
		d := newDesk(t)
		d.configure(socketOn)
		d.write("p/package-lock.json", npmLock(npmjs("a", "1.0.0")))
		d.prefetches("900", rows(row("a", "1.0.0", "0.9", 5)))
		d.write("cache/socket-prefetch.json", bad)
		code, _, said := d.run(d.Prefetch, d.path("p"))
		if code != 0 || d.socketQuestions() != 0 || d.read("cache/socket-prefetch.json") != bad ||
			!strings.Contains(said, "check socket-prefetch.json in safe's cache directory, and preserve the day's count") || strings.Contains(said, d.path("cache")) {
			t.Errorf("%s: exit %d, %s", bad, code, said)
		}
	}
}

func TestSasReserveConfigParsingAndBounds(t *testing.T) {
	for name, one := range map[string]struct {
		config  string
		reserve int
		calls   int
		want    string
	}{
		"omitted default":      {socketOn, 0, 3, "(300 of today's 300 units used)"},
		"explicit opt-out":     {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":0}}}`, 0, 3, "(300 of today's 300 units used)"},
		"valid reserve":        {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100}}}`, 100, 2, "(200 of today's 300 units used, 100 configured as the Sas reserve)"},
		"whole float":          {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100.0}}}`, 0, 3, "(300 of today's 300 units used)"},
		"scientific notation":  {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":1e2}}}`, 0, 3, "(300 of today's 300 units used)"},
		"rounds to integer":    {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100.00000000000000001}}}`, 0, 3, "(300 of today's 300 units used)"},
		"full reserve":         {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":300}}}`, 300, 0, "(0 of today's 300 units used, 300 configured as the Sas reserve); 1 wait for the next runs"},
		"above total clamped":  {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":500}}}`, 300, 0, "(0 of today's 300 units used, 300 configured as the Sas reserve); 1 wait for the next runs"},
		"huge integer clamped": {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":999999999999999999999}}}`, 300, 0, "(0 of today's 300 units used, 300 configured as the Sas reserve); 1 wait for the next runs"},
		"zero total clamps":    {`{"install":{"socket":{"prefetch_daily_units":0,"sas_reserve_units":100}}}`, 0, 0, "(0 of today's 0 units used); 1 wait for the next runs"},
		"negative":             {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":-100}}}`, 0, 3, "(300 of today's 300 units used)"},
		"fractional":           {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":100.5}}}`, 0, 3, "(300 of today's 300 units used)"},
		"string number":        {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":"100"}}}`, 0, 3, "(300 of today's 300 units used)"},
		"non-numeric string":   {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":"abc"}}}`, 0, 3, "(300 of today's 300 units used)"},
		"boolean":              {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":true}}}`, 0, 3, "(300 of today's 300 units used)"},
		"null":                 {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":null}}}`, 0, 3, "(300 of today's 300 units used)"},
		"object":               {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":{}}}}`, 0, 3, "(300 of today's 300 units used)"},
		"array":                {`{"install":{"socket":{"prefetch_daily_units":300,"sas_reserve_units":[100]}}}`, 0, 3, "(300 of today's 300 units used)"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDesk(t)
			d.configure(one.config)
			if got := d.prefetchQuota(false).sasReserve; got != one.reserve {
				t.Fatalf("reserve = %d, want %d", got, one.reserve)
			}
			d.prefetches("900", rows(row("p1", "1.0.0", "0.9", 5), row("p2", "1.0.0", "0.9", 5), row("p3", "1.0.0", "0.9", 5)))
			var last string
			for i := 1; i <= 3; i++ {
				dir := "p" + strconv.Itoa(i)
				d.write(dir+"/package-lock.json", npmLock(npmjs(dir, "1.0.0")))
				code, _, said := d.run(d.Prefetch, d.path(dir))
				if code != 0 {
					t.Fatalf("run %d exit %d: %s", i, code, said)
				}
				last = said
			}
			if got := len(d.batches()); got != one.calls {
				t.Errorf("%d calls, want %d (last: %s)", got, one.calls, last)
			}
			if !strings.Contains(last, one.want) {
				t.Errorf("last line %q missing %q", last, one.want)
			}
		})
	}
}
