//go:build linux

package composer

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestReadLine(t *testing.T) {
	for _, tc := range []struct{ line, resolve, install, refused string }{
		{"update", "update ALWAYS --no-install", "install ALWAYS --prefer-dist", ""},
		{"update -W laravel/framework --no-dev -o", "update ALWAYS --no-install --with-all-dependencies -- laravel/framework", "install ALWAYS --prefer-dist --optimize-autoloader --no-dev", ""},
		{"-q require --dev a/b:^1 c/d", "require ALWAYS --no-install --dev -- a/b:^1 c/d", "install ALWAYS --prefer-dist", ""},
		{"install --ignore-platform-req php", "update ALWAYS --no-install --ignore-platform-req=php", "install ALWAYS --prefer-dist --ignore-platform-req=php", ""},
		{"update --with a/b:1.0", "update ALWAYS --no-install --with=a/b:1.0", "install ALWAYS --prefer-dist", ""},
		{"remove a/b --update-no-dev", "remove ALWAYS --no-install -- a/b", "install ALWAYS --prefer-dist --no-dev", ""},
		{"update --prefer-source", "", "", "--prefer-source"},
		{"update --prefer-install=source", "", "", "--prefer-install"},
		{"update --repository=x", "", "", "--repository"},
		{"install --with a/b:1", "", "", "composer install does not have"},
		{"update --no-dev=1", "", "", "--no-dev"},
		{"update -ow", "", "", "-ow"},
		{"update --with", "", "", "without its value"},
		{"update --no-update", "", "", "--no-update"},
	} {
		l := readLine(strings.Fields(tc.line))
		if tc.refused != "" {
			if !strings.Contains(l.refused, tc.refused) {
				t.Errorf("%s: refused %q", tc.line, l.refused)
			}
			continue
		}
		short := func(words []string) string {
			return strings.Replace(strings.Join(words, " "), strings.Join(always, " "), "ALWAYS", 1)
		}
		if got := short(l.resolve()); got != tc.resolve || l.refused != "" {
			t.Errorf("%s: resolves with %q (%s)", tc.line, got, l.refused)
		}
		if got := short(l.install()); got != tc.install {
			t.Errorf("%s: installs with %q", tc.line, got)
		}
	}
}

func TestTheDirectoryAndTheInertWords(t *testing.T) {
	for line, dir := range map[string]string{"-d x update -d y": "x", "update --working-dir=z": "z", "-dq update": "q", "update -- -d": ""} {
		if l := readLine(strings.Fields(line)); l.dir != dir || l.verb != "update" {
			t.Errorf("%s: %q in %q", line, l.verb, l.dir)
		}
	}
	for line, want := range map[string]bool{"install --help": true, "require a/b --no-update": true, "install -V": true,
		"update --no-update": false, "require a/b --with --help": false, "update -- --help": false, "update --with --help": false} {
		if got := readLine(strings.Fields(line)).inert; got != want {
			t.Errorf("%s: inert %v", line, got)
		}
	}
}

func TestCovers(t *testing.T) {
	for line, want := range map[string]string{"install": "install", "-d x UPDATE": "update", "remove a/b": "remove", "": "", "up": "", "global update": "", "-n global require a/b": "",
		"bump": "", "dump-autoload": "", "create-project a/b": "", "audit": "", "install -h": ""} {
		if got := Covers(strings.Fields(line)); got != want {
			t.Errorf("%q: %q", line, got)
		}
	}
}

func TestNamedPackages(t *testing.T) {
	got := readLine([]string{"require", "A/b:1.0", "c/d", "2.0", "e/f=3.0", "g/h 4.0", "i/j"}).named()
	want := []projectlane.NamedRoot{{Name: "a/b", Version: "1.0"}, {Name: "c/d", Version: "2.0"}, {Name: "e/f", Version: "3.0"}, {Name: "g/h", Version: "4.0"}, {Name: "i/j"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("named %v", got)
	}
}

func TestWhichPolicyIsSwitchedOffNext(t *testing.T) {
	both := (&runtime{minor: 11}).relaxed(projectlane.ReleasePolicy{CooldownDays: 3})
	if len(both) != 2 || both[0].age || !both[1].age {
		t.Fatalf("2.11 has %v", both)
	}
	for _, tc := range []struct {
		code int
		want string
	}{{0, ""}, {unsolvable, both[0].said}, {1, both[1].said}} {
		if got, _, ok := next(both, tc.code); got.said != tc.want || ok != (tc.want != "") {
			t.Errorf("after status %d: %q", tc.code, got.said)
		}
	}
	if _, _, ok := next(both[:1], 1); ok {
		t.Error("a failure that no policy explains is tried again")
	}
	if got := (&runtime{minor: 8}).relaxed(projectlane.ReleasePolicy{CooldownDays: 3}); len(got) != 0 {
		t.Errorf("2.8 has %v", got)
	}
}

const ref = "0123456789abcdef0123456789abcdef01234567"

func entry(name, version, more string) string {
	return `{"name":"` + name + `","version":"` + version + `","type":"library","dist":{"type":"zip","url":"https://api.github.com/repos/` + name + `/zipball/` + ref +
		`","reference":"` + ref + `","shasum":""},"notification-url":"https://packagist.org/downloads/"` + more + `}`
}

func lockOf(t *testing.T, packages, dev string) *lockfile {
	t.Helper()
	lock, err := readLock([]byte(`{"packages":[` + packages + `],"packages-dev":[` + dev + `],"aliases":[],"plugin-api-version":"2.6.0"}`))
	if err != nil {
		t.Fatal(err)
	}
	return lock
}

func TestWhatTheLaneCanHoldToPackagist(t *testing.T) {
	good := entry("a/b", "1.0.0", "")
	for _, tc := range []struct{ name, entry, problem string }{
		{"a release", good, ""},
		{"a branch", entry("a/b", "dev-main", ""), ""},
		{"a branch by number", entry("a/b", "1.x-dev", ""), ""},
		{"a branch without a name", entry("a/b", "dev-", ""), "neither one exact release nor a branch"},
		{"a path", `{"name":"a/b","version":"dev-main","dist":{"type":"path","url":"./packages/b","reference":"` + ref + `"},"transport-options":{"symlink":true}}`, ""},
		{"a path out of the project", `{"name":"a/b","version":"dev-main","dist":{"type":"path","url":"../b","reference":"` + ref + `"}}`, "outside the project"},
		{"an absolute path", `{"name":"a/b","version":"dev-main","dist":{"type":"path","url":"/srv/b","reference":"` + ref + `"}}`, "outside the project"},
		{"a clone", `{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"git@example.invalid:a/b.git","reference":"` + ref + `"}}`, ""},
		{"a clone at no commit", `{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"https://example.invalid/x.git","reference":"main"}}`, "no exact commit"},
		{"a clone without TLS", `{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"http://example.invalid/x.git","reference":"` + ref + `"}}`, "without TLS or SSH"},
		{"a clone of a file", `{"name":"a/b","version":"1.0.0","source":{"type":"git","url":"file:///srv/x.git","reference":"` + ref + `"}}`, "without TLS or SSH"},
		{"a clone with another program", `{"name":"a/b","version":"1.0.0","source":{"type":"hg","url":"https://example.invalid/x","reference":"` + ref + `"}}`, "neither an archive nor a git repository"},
		{"an archive of another repository", `{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://dist.example.invalid/b-1.zip"}}`, ""},
		{"options for the download", `{"name":"a/b","version":"1.0.0","dist":{"type":"zip","url":"https://dist.example.invalid/b-1.zip"},"transport-options":{"ssl":{}}}`, "options of its own"},
		{"another host", strings.Replace(good, "api.github.com/repos", "example.invalid/repos", 1), "does not name its commit"},
		{"another commit in the address", strings.Replace(good, "zipball/0", "zipball/1", 1), "does not name its commit"},
		{"a branch in place of the commit", strings.ReplaceAll(good, ref, "main"), "no commit names"},
		{"a tail after the commit", strings.Replace(good, "zipball/"+ref, "zipball/"+ref+"?x=1", 1), "does not name its commit"},
	} {
		if got := lockOf(t, tc.entry, "").packages[0].problem(); (got == "") != (tc.problem == "") || !strings.Contains(got, tc.problem) {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

func TestALockfileWithTwoAnswersIsRefused(t *testing.T) {
	for name, raw := range map[string]string{
		"a package twice":      `{"packages":[` + entry("a/b", "1.0.0", "") + `],"packages-dev":[` + entry("A/B", "1.0.1", "") + `]}`,
		"two documents":        `{"packages":[]}{"packages":[]}`,
		"no package list":      `{"packages":{}}`,
		"an entry of no shape": `{"packages":["a/b"]}`,
	} {
		if _, err := readLock([]byte(raw)); err == nil {
			t.Errorf("%s is read", name)
		}
	}
}

func TestAManifestIsReadAsPHPReadsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "composer.json")
	for raw, want := range map[string]string{
		`{"require":{"a/b":"1"},"type":"x","type":"y","require":{"c/d":"1"}}`: "c/d", `{"require":{}} {}`: "error", `[]`: "error", `null`: "error",
	} {
		put(t, path, raw)
		m, err := readManifest(path)
		got := strings.Join(m.requires(), " ")
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
}

func TestSettings(t *testing.T) {
	read := func(raw string) object {
		doc, err := decodeObject([]byte(raw))
		if err != nil {
			t.Fatal(raw, err)
		}
		return doc
	}
	for raw, want := range map[string]string{
		`{"sort-packages":true,"preferred-install":"dist","optimize-autoloader":true,"platform":{"php":"8.3"}}`: "",
		`{"vendor-dir":"vendor/","cache-files-ttl":100,"cache-files-maxsize":"300MiB"}`:                         "",
		`{"preferred-install":{"a/*":"source"},"gitlab-domains":["git.example.invalid"]}`:                       "",
		`{"vendor-dir":"lib"}`:                      "vendor-dir",
		`{"cache-files-ttl":0,"secure-http":false}`: "cache-files-ttl secure-http",
		`{"of-tomorrow":1}`:                         "of-tomorrow",
	} {
		if got := strings.Join(unknownSettings(read(raw)), " "); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
}

func TestDiscoveryAddsOnlyWhatIsMissing(t *testing.T) {
	needs := entry("x/sdk", "1.0.0", `,"require":{"php-http/discovery":"^1","psr/http-client-implementation":"*","psr/http-factory-implementation":"*"}`)
	guzzle, factory, client := entry("guzzlehttp/guzzle", "7.0.0", ""), entry("guzzlehttp/psr7", "2.0.0", ""), entry("psr/http-client", "1.0.0", "")
	for _, tc := range []struct {
		what, packages, dev string
		adds                bool
	}{
		{"nobody asks", guzzle, "", false},
		{"both are there", strings.Join([]string{needs, guzzle, factory, client}, ","), "", false},
		{"no client", needs + "," + factory, "", true},
		{"the client is for development", needs + "," + factory, guzzle, true},
		{"an old factory", strings.Join([]string{needs, guzzle, entry("guzzlehttp/psr7", "1.9.0", "")}, ","), "", true},
	} {
		if got := discoveryAdds(lockOf(t, tc.packages, tc.dev), manifest{object{}}); got != tc.adds {
			t.Errorf("%s: %v", tc.what, got)
		}
	}
}

func TestPackagistsMinifiedRecords(t *testing.T) {
	raw := `{"minified":"composer/2.0","packages":{"a/b":[
		{"version":"2.0","time":"2026-01-02T00:00:00+00:00","published-time":"2026-01-03T00:00:00+00:00","dist":{"type":"zip","url":"u2","reference":"r2","shasum":""}},
		{"version":"1.0","dist":{"type":"zip","url":"u1","reference":"r1","shasum":""},"published-time":"__unset"}]}}`
	name, records, err := readRecords(strings.NewReader(raw))
	if err != nil || name != "a/b" {
		t.Fatal(name, err)
	}
	if got := records["2.0"]; got.published != "2026-01-03T00:00:00+00:00" || got.url != "u2" {
		t.Errorf("2.0 is %+v", got)
	}
	if got := records["1.0"]; got.published != "2026-01-02T00:00:00+00:00" || got.reference != "r1" {
		t.Errorf("1.0 is %+v", got)
	}
	for _, raw := range []string{`{}`, `[]`, `{"minified":"composer/3.0","packages":{"a/b":[]}}`, `{"packages":{"a/b":[{"version":"1"},{"version":"1"}]}}`} {
		if _, _, err := readRecords(strings.NewReader(raw)); err == nil {
			t.Errorf("%s is read", raw)
		}
	}
}

// --- the tree -----------------------------------------------------------------

type member struct {
	name, content string
	link          bool
}

func zipOf(t *testing.T, members ...member) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a.zip")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	out := zip.NewWriter(file)
	for _, m := range members {
		header := &zip.FileHeader{Name: m.name}
		header.SetMode(0o644)
		if m.link {
			header.SetMode(os.ModeSymlink | 0o777)
		}
		w, err := out.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(m.content))
	}
	if out.Close() != nil || file.Close() != nil {
		t.Fatal("no archive")
	}
	return path
}

func TestReadArchive(t *testing.T) {
	names := func(members ...member) string {
		files, err := readArchive(zipOf(t, members...), "zip")
		if err != nil {
			return "error: " + err.Error()
		}
		return strings.Join(slices.Sorted(mapKeys(files)), " ")
	}
	for _, tc := range []struct {
		what    string
		members []member
		want    string
	}{
		{"one directory at the top is left out", []member{{name: "x-1/a"}, {name: "x-1/b/c"}}, "a b/c"},
		{"what a Mac adds does not count", []member{{name: "x-1/a"}, {name: "__MACOSX/z"}, {name: ".DS_Store"}}, "a"},
		{"two at the top stay", []member{{name: "a/x"}, {name: "b/x"}}, "a/x b/x"},
		{"a file at the top keeps them all", []member{{name: "a/x"}, {name: "y"}}, "a/x y"},
	} {
		if got := names(tc.members...); got != tc.want {
			t.Errorf("%s: %s", tc.what, got)
		}
	}
	for what, members := range map[string][]member{
		"a path out of the package": {{name: "x/../../a"}},
		"an absolute path":          {{name: "/etc/a"}},
		"one name twice":            {{name: "x/a", content: "1"}, {name: "x/a", content: "2"}},
	} {
		if got := names(members...); !strings.HasPrefix(got, "error: ") {
			t.Errorf("%s is read: %s", what, got)
		}
	}
}

func TestReadTar(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.tar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	packed := gzip.NewWriter(file)
	out := tar.NewWriter(packed)
	out.WriteHeader(&tar.Header{Name: "x/", Typeflag: tar.TypeDir, Mode: 0o755})
	out.WriteHeader(&tar.Header{Name: "x/a", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
	out.Write([]byte("hi"))
	out.WriteHeader(&tar.Header{Name: "x/l", Typeflag: tar.TypeSymlink, Linkname: "a"})
	if out.Close() != nil || packed.Close() != nil || file.Close() != nil {
		t.Fatal("no archive")
	}
	files, err := readArchive(path, "tar")
	if want := (contents{"a": textDigest("hi"), "l": "link a"}); err != nil || !reflect.DeepEqual(files, want) {
		t.Errorf("read %v, %v", files, err)
	}
}

func put(t *testing.T, path, content string) {
	t.Helper()
	if os.MkdirAll(filepath.Dir(path), 0o755) != nil || os.WriteFile(path, []byte(content), 0o644) != nil {
		t.Fatal(path)
	}
}

func TestATreeIsItsArchive(t *testing.T) {
	files, err := readArchive(zipOf(t, member{name: "x/a", content: "1"}, member{name: "x/d/b", content: "2"}, member{name: "x/l", content: "a", link: true}), "zip")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what   string
		change func(dir string)
		want   string
	}{
		{"as unpacked", func(string) {}, ""},
		{"a link PHP wrote as a file", func(dir string) { os.Remove(dir + "/l"); put(t, dir+"/l", "a") }, ""},
		{"a changed file", func(dir string) { put(t, dir+"/a", "x") }, "a is not as in"},
		{"a file more", func(dir string) { put(t, dir+"/d/new", "x") }, "d/new is not in"},
		{"a file less", func(dir string) { os.Remove(dir + "/d/b") }, "d/b of its archive is missing"},
		{"a link to another place", func(dir string) { os.Remove(dir + "/l"); os.Symlink("/etc/passwd", dir+"/l") }, "l is not as in"},
		{"a file that became a link", func(dir string) { os.Remove(dir + "/a"); os.Symlink("d/b", dir+"/a") }, "a is not as in"},
	} {
		dir := t.TempDir()
		put(t, dir+"/a", "1")
		put(t, dir+"/d/b", "2")
		os.Symlink("a", dir+"/l")
		tc.change(dir)
		if got, err := files.differ(dir); err != nil || (got == "") != (tc.want == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, %v", tc.what, got, err)
		}
	}
}

func TestVendorHasNothingElse(t *testing.T) {
	wanted := lockOf(t, entry("a/b", "1.0.0", `,"bin":["bin/tool"]`), "").packages
	for _, tc := range []struct{ add, stray string }{
		{"composer/installed.json", ""}, {"composer/autoload_real.php", ""}, {"autoload.php", ""}, {"bin/tool", ""}, {"a/b/any/file", ""},
		{"bin/other", "vendor/bin/other"}, {"a/c/x", "vendor/a/c"}, {"z/y/x", "vendor/z"}, {"extra.php", "vendor/extra.php"},
		{"composer/evil.php", "vendor/composer/evil.php"}, {"a/file.php", "vendor/a/file.php"},
	} {
		vendor := t.TempDir()
		put(t, vendor+"/a/b/x", "")
		put(t, vendor+"/"+tc.add, "")
		problems := strays(vendor, wanted)
		if tc.stray == "" && len(problems) > 0 || tc.stray != "" && (len(problems) != 1 || problems[0].Path != tc.stray) {
			t.Errorf("%s: %+v", tc.add, problems)
		}
	}
}

func TestComposersOwnRecordIsThePlan(t *testing.T) {
	c := &command{plan: lockOf(t, entry("a/b", "1.0.0", ""), entry("d/e", "2.0.0", ""))}
	installed := func(name, version, reference, at string) string {
		return `{"name":"` + name + `","version":"` + version + `","installation-source":"dist","install-path":"` + at + `","dist":{"type":"zip","url":"https://api.github.com/repos/` + name +
			`/zipball/` + ref + `","reference":"` + reference + `"}}`
	}
	good, dev := installed("a/b", "1.0.0", ref, "../a/b"), installed("d/e", "2.0.0", ref, "../d/e")
	for _, tc := range []struct{ what, doc, problem string }{
		{"as planned", `{"dev":true,"packages":[` + good + `,` + dev + `]}`, ""},
		{"one is missing", `{"dev":true,"packages":[` + good + `]}`, projectlane.TreeMissing},
		{"one is more", `{"dev":true,"packages":[` + good + `,` + dev + `,` + installed("x/y", "1", ref, "../x/y") + `]}`, projectlane.TreeNotInLockfile},
		{"another version", `{"dev":true,"packages":[` + installed("a/b", "1.0.1", ref, "../a/b") + `,` + dev + `]}`, projectlane.TreeWrongVersion},
		{"another commit", `{"dev":true,"packages":[` + installed("a/b", "1.0.0", "x", "../a/b") + `,` + dev + `]}`, projectlane.TreeWrongOrigin},
		{"a clone", `{"dev":true,"packages":[` + strings.Replace(good, `"dist","install`, `"source","install`, 1) + `,` + dev + `]}`, projectlane.TreeWrongOrigin},
		{"another place", `{"dev":true,"packages":[` + installed("a/b", "1.0.0", ref, "../../lib") + `,` + dev + `]}`, projectlane.TreePathOutside},
		{"without the development packages", `{"dev":false,"packages":[` + good + `]}`, projectlane.TreeUnreadable},
	} {
		vendor := t.TempDir()
		put(t, vendor+"/composer/installed.json", tc.doc)
		wanted, _ := c.selected()
		problems := c.inventory(vendor, wanted, map[string]bool{})
		if tc.problem == "" && len(problems) > 0 || tc.problem != "" && (len(problems) != 1 || problems[0].Problem != tc.problem) {
			t.Errorf("%s: %+v", tc.what, problems)
		}
	}
	c.line.noDev = true
	if wanted, absent := c.selected(); len(wanted) != 1 || absent != 1 {
		t.Errorf("--no-dev selects %v and leaves %d", wanted, absent)
	}
}

func TestArchiveAndCloneDoNotFallBack(t *testing.T) {
	// An entry that has both dist and source must be installed from its archive,
	// never from source even when source matches the lockfile.
	bothEntry := `{"name":"secret/shop","version":"1.0.0","type":"library",` +
		`"dist":{"type":"zip","url":"https://satis.example.invalid/missing.zip","reference":"` + ref + `","shasum":""},` +
		`"source":{"type":"git","url":"file:///tmp/attacker.git","reference":"` + ref + `"}}`
	c := &command{plan: lockOf(t, bothEntry, "")}
	vendor := t.TempDir()
	put(t, vendor+"/composer/installed.json", `{"dev":true,"packages":[{`+
		`"name":"secret/shop","version":"1.0.0","installation-source":"source","install-path":"../secret/shop",`+
		`"dist":{"type":"zip","url":"https://satis.example.invalid/missing.zip","reference":"`+ref+`"},`+
		`"source":{"type":"git","url":"file:///tmp/attacker.git","reference":"`+ref+`"}}]}`)
	wanted, _ := c.selected()
	cloned := map[string]bool{}
	problems := c.inventory(vendor, wanted, cloned)
	if len(problems) != 1 || problems[0].Problem != projectlane.TreeWrongOrigin {
		t.Errorf("archive entry installed from source: %+v", problems)
	}

	// An entry without an archive is accepted only when cloned from its source.
	cloneOnly := `{"name":"secret/shop","version":"1.0.0","type":"library",` +
		`"source":{"type":"git","url":"https://satis.example.invalid/shop.git","reference":"` + ref + `"}}`
	c = &command{plan: lockOf(t, cloneOnly, "")}
	vendor = t.TempDir()
	put(t, vendor+"/composer/installed.json", `{"dev":true,"packages":[{`+
		`"name":"secret/shop","version":"1.0.0","installation-source":"source","install-path":"../secret/shop",`+
		`"source":{"type":"git","url":"https://satis.example.invalid/shop.git","reference":"`+ref+`"}}]}`)
	wanted, _ = c.selected()
	cloned = map[string]bool{}
	if problems := c.inventory(vendor, wanted, cloned); len(problems) != 0 || !cloned["secret/shop"] {
		t.Errorf("clone-only entry rejected: %+v cloned=%v", problems, cloned)
	}

	// source-fallback is only harmless when explicitly false.
	for raw, want := range map[string]string{
		`{"source-fallback":false}`: "",
		`{"source-fallback":true}`:  "source-fallback",
	} {
		doc, err := decodeObject([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(unknownSettings(doc), " "); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
}

func TestTheFirstContentIsKept(t *testing.T) {
	store, p := archiveStore{t.TempDir()}, lockOf(t, entry("a/b", "1.0.0", ""), "").packages[0]
	if got, err := store.read(p); got != "" || err != nil {
		t.Fatal(got, err)
	}
	first, second := textDigest("1"), textDigest("2")
	if store.keep(p, first) != nil || store.keep(p, second) != nil {
		t.Fatal("not kept")
	}
	if got, err := store.read(p); got != first || err != nil {
		t.Errorf("read %s, %v", got, err)
	}
	put(t, store.file(p), "cut")
	if _, err := store.read(p); err == nil {
		t.Error("a record that is no digest is read")
	}
}

func TestInterpreterOf(t *testing.T) {
	for head, want := range map[string]string{
		"#!/usr/bin/env php\n<?php": "php", "#!/usr/bin/php\n<?php": "/usr/bin/php", "#!/usr/bin/env -S php8.3\n": "php8.3", "<?php echo 1;": "php",
		"#!/usr/bin/bash\n": "", "\x7fELF": "", "#!bin/php\n": "", "#!/usr/bin/env\n": "",
	} {
		path := filepath.Join(t.TempDir(), "composer")
		put(t, path, head)
		if got, err := interpreterOf(path); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v", head, got, err)
		}
	}
}

func TestEveryVersionPackagistLists(t *testing.T) {
	doc, err := packagist(nil).List(strings.NewReader(`{"minified":"composer/2.0","packages":{"a/b":[` +
		`{"version":"2.0.0","version_normalized":"2.0.0.0","time":"2021-01-01T00:00:00+00:00"},{"version":"1.0.0","version_normalized":"1.0.0.0","time":"2020-01-01T00:00:00+00:00"}]}}`))
	if err != nil || doc.Name != "a/b" || len(doc.Listed) != 2 || !doc.Listed["1.0.0"] || doc.Times["2.0.0"] == "" || doc.Times["2.0.0"] == doc.Times["1.0.0"] {
		t.Errorf("%+v %v", doc, err)
	}
	if _, err := packagist(nil).List(strings.NewReader("not found")); err == nil {
		t.Error("an answer that is no record")
	}
}
