package pkgaudit

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// madeUp stands for a credential in a registry's address. No output, record or
// error of safe may hold it.
const madeUp = "made-up-s3cret"

// managers is a desk whose caller has package managers of the test: shell
// scripts, by name.
func managers(t *testing.T, scripts map[string]string) *desk {
	t.Helper()
	bin := t.TempDir()
	for name, script := range scripts {
		if err := os.WriteFile(bin+"/"+name, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return newDesk(t, "PATH="+bin+":/usr/bin:/bin")
}

func (d *desk) keepsSecret(t *testing.T, name string) {
	t.Helper()
	for _, file := range []string{"out", "err", "result.json", "data/audit/audit-log.jsonl", "config/run/install-known.json"} {
		if strings.Contains(d.read(file), madeUp) {
			t.Errorf("%s: the credential is in %s", name, file)
		}
	}
	if asked := strings.Join(d.asked, " "); strings.Contains(asked, madeUp) || strings.Contains(asked, "own") {
		t.Errorf("%s: a public service was asked: %s", name, asked)
	}
}

func TestAPrivatePackageComesFromItsRegistryOrIsRefused(t *testing.T) {
	for _, one := range []struct {
		name, npm, spec, blocked string
		want                     int
		said                     string
	}{
		{"mapped", "echo https://npm.example/r/", "@own/x@1.0.0", "", exitPrivate, "ALLOWED_VIA_PRIVATE_REGISTRY: @own/x@1.0.0"},
		{"mapped elsewhere", "echo https://user:" + madeUp + "@evil.example/r/?token=" + madeUp + "#" + madeUp, "@own/x@1.0.0", "", exitBlock, "https://evil.example/r"},
		{"npm is asked with its update check off, as the last word", `for last; do :; done; [ "$last" = --update-notifier=false ] && echo https://npm.example/r/`, "@own/x@1.0.0", "", exitPrivate, "ALLOWED_VIA_PRIVATE_REGISTRY"},
		{"beside the origin", "echo https://npm.example/r-other/", "@own/x@1.0.0", "", exitBlock, "npm.example/r-other"},
		{"not mapped", "echo undefined", "@own/x@1.0.0", "", exitBlock, "its default registry"},
		{"npm does not answer", "exit 1", "@own/x@1.0.0", "", exitPrivateAsk, "audit-infrastructure breakage"},
		{"a range", "echo https://npm.example/r/", "@own/x@^1.0.0", "", exitPrivateAsk, "exact version"},
		{"no version", "echo https://npm.example/r/", "@own/x", "", exitPrivateAsk, "exact version"},
		{"an address", "echo https://npm.example/r/", "@own/x@https://user:" + madeUp + "@npm.example/r/x.tgz?token=" + madeUp, "", exitPrivateAsk, "exact version"},
		{"blocked here", "echo https://npm.example/r/", "@own/x@1.0.0", `{"packages":{"@own/x":{"reason":"no"}}}`, exitBlock, "blocklist names it (no)"},
		{"a blocklist nobody can read", "echo https://npm.example/r/", "@own/x@1.0.0", `{`, exitPrivateAsk, "could not be read"},
	} {
		d := managers(t, map[string]string{"npm": one.npm})
		d.private("npm", "@own/*")
		d.lead.ResultOut = d.path("result.json")
		if one.blocked != "" {
			d.write("config/run/blocked.json", one.blocked)
		}
		code, errOut := d.gateNpm(one.spec)
		if code != one.want || !strings.Contains(errOut, one.said) {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
		d.keepsSecret(t, one.name)
	}
}

// npm does not print a registry whose address holds a credential. Its own
// loader is then asked.
func TestARegistryWithACredentialIsFound(t *testing.T) {
	d := managers(t, map[string]string{"node": `printf '%s\n' "$@" >'` + t.TempDir() + `/words'; echo '"https://npm.example/r/"'`})
	const refuses = "#!/bin/sh\necho 'The @own:registry option is protected, and cannot be retrieved in this way' >&2\nexit 1\n"
	npm := d.write("lib/node_modules/npm/bin/npm-cli.js", refuses)
	script := d.write("bin/npm", refuses)
	bin := strings.Split(d.host.Caller.Get("PATH"), ":")[0]
	d.private("npm", "@own/*")
	// npm's own program, or the script a version manager puts in its place.
	for _, target := range []string{npm, script} {
		if err := os.Chmod(target, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Remove(bin + "/npm")
		if err := os.Symlink(target, bin+"/npm"); err != nil {
			t.Fatal(err)
		}
		if code, errOut := d.gateNpm("@own/x@1.0.0"); code != exitPrivate {
			t.Errorf("%s: exit %d\n%s", target, code, errOut)
		}
	}
	os.WriteFile(bin+"/node", []byte("#!/bin/sh\nexit 3\n"), 0o755) //nolint:errcheck
	if code, errOut := d.gateNpm("@own/x@1.0.0"); code != exitPrivateAsk {
		t.Errorf("a loader that fails: exit %d\n%s", code, errOut)
	}
}

func TestTheLoaderOfAnInstalledNpm(t *testing.T) {
	npm, _ := exec.LookPath("npm")
	node, _ := exec.LookPath("node")
	if npmHome(npm) == "" || node == "" {
		t.Skip("PATH has no npm with its own program beside it")
	}
	d := newDesk(t, "PATH="+filepath.Dir(npm)+":"+filepath.Dir(node)+":/usr/bin:/bin", "NPM_TOKEN="+madeUp)
	d.private("npm", "@own/*")
	for name, address := range map[string]string{
		"in the address": "https://user:" + madeUp + "@npm.example/r/", "from the environment": "https://user:${NPM_TOKEN}@npm.example/r/",
		"in the query": "https://npm.example/r/?t=" + madeUp, "none": "https://npm.example/r/",
	} {
		d.write("home/.npmrc", "@own:registry="+address+"\n")
		if code, errOut := d.gateNpm("@own/x@1.0.0"); code != exitPrivate {
			t.Errorf("%s: exit %d\n%s", name, code, errOut)
		}
		d.keepsSecret(t, name)
	}
	d.write("home/.npmrc", "@own:registry=https://user:"+madeUp+"@evil.example/r/\n")
	if code, errOut := d.gateNpm("@own/x@1.0.0"); code != exitBlock || !strings.Contains(errOut, "evil.example") {
		t.Errorf("mapped elsewhere: exit %d\n%s", code, errOut)
	}
	d.keepsSecret(t, "mapped elsewhere")
}

// A followed name is private because of a signer. When the signers cannot be
// read, the name must not become public without a word.
func TestARegisterNobodyCanReadStopsTheAudit(t *testing.T) {
	d := newDesk(t)
	d.write("config/run/private-follow-state.json", `{"origins":{}}`)
	if code, errOut := d.gateNpm("fine@1.0.0"); code != exitLocalApproval {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	for name, damage := range map[string][2]string{
		"signers of another shape": {"config.json", `{"follow":{"signers":"x"}}`}, "a signer that is no fingerprint": {"config.json", `{"follow":{"signers":["x"]}}`},
		"a configuration that is no JSON": {"config.json", `{`}, "a follow state that is no JSON": {"private-follow-state.json", `{`},
		"a register that is no JSON": {"private-registries.json", `{`},
	} {
		d := newDesk(t)
		d.write("config/run/private-follow-state.json", `{"origins":{}}`)
		d.write("config/run/"+damage[0], damage[1])
		code, errOut := d.gateNpm("@own/x@1.0.0")
		if code != exitInfrastructure || !strings.Contains(errOut, "repair them at an operator terminal") || len(d.asked) != 0 {
			t.Errorf("%s: exit %d, asked %q\n%s", name, code, d.asked, errOut)
		}
	}
	for name, setup := range map[string]func(*desk){
		"empty private-registries.json": func(d *desk) {
			d.write("config/run/private-registries.json", "")
		},
		"dangling private-registries.json": func(d *desk) {
			if err := os.Symlink(d.path("missing.json"), d.path("config/run/private-registries.json")); err != nil {
				t.Fatal(err)
			}
		},
		"empty private-follow-state.json": func(d *desk) {
			d.write("config/run/private-follow-state.json", "   \n")
		},
		"dangling private-follow-state.json": func(d *desk) {
			if err := os.Symlink(d.path("missing.json"), d.path("config/run/private-follow-state.json")); err != nil {
				t.Fatal(err)
			}
		},
		"dangling config.json with follow state": func(d *desk) {
			d.write("config/run/private-follow-state.json", `{"origins":{}}`)
			os.Remove(d.path("config/run/config.json"))
			if err := os.Symlink(d.path("missing.json"), d.path("config/run/config.json")); err != nil {
				t.Fatal(err)
			}
		},
		"unicode-folded follow signers": func(d *desk) {
			d.write("config/run/private-follow-state.json", `{"origins":{}}`)
			d.write("config/run/config.json", "{\"follow\":{\"signers\":[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"],\"\u017figners\":[]}}")
		},
	} {
		d := newDesk(t)
		setup(d)
		code, errOut := d.gateNpm("@own/x@1.0.0")
		if code != exitInfrastructure || !strings.Contains(errOut, "repair them at an operator terminal") || len(d.asked) != 0 {
			t.Errorf("%s: exit %d, asked %q\n%s", name, code, d.asked, errOut)
		}
	}
}

func TestAPrivatePythonPackageHasOneIndex(t *testing.T) {
	const own, probe = "https://npm.example/r/simple", "https://pypi.org/simple/own-lib/"
	for _, one := range []struct {
		name  string
		args  []string
		probe string
		want  int
	}{
		{"its index alone", []string{"--python-isolated", "--registry", own}, "404", exitPrivate},
		{"a name of the index", []string{"--python-isolated", "--registry", "own=" + own}, "410", exitPrivate},
		{"PyPI serves the name", []string{"--python-isolated", "--registry", own}, "200", exitBlock},
		{"PyPI does not answer", []string{"--python-isolated", "--registry", own}, "", exitPrivateAsk},
		{"PyPI is ill", []string{"--python-isolated", "--registry", own}, "503", exitPrivateAsk},
		{"no index", []string{"--python-isolated"}, "404", exitBlock},
		{"another index", []string{"--python-isolated", "--registry", "https://user:" + madeUp + "@evil.example/simple"}, "404", exitBlock},
		{"a directory too", []string{"--python-isolated", "--registry", own, "--registry", "./dir"}, "404", exitBlock},
		{"the configuration files apply", []string{"--registry", own}, "404", exitPrivateAsk},
	} {
		d := newDesk(t)
		d.private("python", "own-lib")
		if one.probe != "" {
			d.answers[probe] = one.probe
		}
		code, _, errOut := d.run(d.Package, append([]string{"Own_Lib==1.0", "--ecosystem", "python", "--gate", "install"}, one.args...)...)
		if code != one.want || strings.Contains(errOut, madeUp) {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
	}
}

func TestARequirementFileIsReadUnderItsWholeName(t *testing.T) {
	d := newDesk(t)
	d.private("python", "own-lib")
	ask := func(files ...string) (int, string) {
		code, _, errOut := d.run(func(args []string) int { return d.PythonProject(map[string]string{"--gate": "install"}, args) }, files...)
		return code, errOut
	}
	// The link points at a file whose name ends with a line break. Without it,
	// the name is the one of another file.
	d.write("req/real.txt", "left==1.0\n")
	d.write("req/real.txt\n", "own_lib==1.0\n")
	if err := os.Symlink("real.txt\n", d.path("req/link.txt")); err != nil {
		t.Fatal(err)
	}
	if code, errOut := ask(d.path("req/link.txt")); code != exitPrivateAsk || !strings.Contains(errOut, "names private-registry packages (own-lib)") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
	if code, _ := ask(d.path("req/real.txt")); code != exitGO {
		t.Errorf("a file of public names: exit %d", code)
	}
	d.write("req/deep/more.txt", "--no-binary :all:\nOwn.Lib >= 1 ; python_version > '3' # comment\n")
	for name, line := range map[string]string{
		"-r": "-r deep/more.txt", "-rFILE": "-rdeep/more.txt", "--requirement=": "--requirement=deep/more.txt", "-c": "-c deep/more.txt",
		"a line that goes on": "-r \\\n deep/more.txt", "file://": "-r file://" + d.path("req/deep/more.txt"), "Windows ends": "left==1\r\n-r deep/more.txt\r",
	} {
		d.write("req/top.txt", line+"\n")
		if code, errOut := ask(d.path("req/top.txt")); code != exitPrivateAsk || !strings.Contains(errOut, "own-lib") {
			t.Errorf("%s: exit %d\n%s", name, code, errOut)
		}
	}
	for name, line := range map[string]string{
		"an address": "-r https://user:" + madeUp + "@evil.example/r.txt?" + madeUp, "a file that is not there": "-r none.txt", "a directory": "-r deep",
	} {
		d.write("req/top.txt", line+"\n")
		if code, errOut := ask(d.path("req/top.txt")); code != exitPrivateAsk || !strings.Contains(errOut, "could not be fully inventoried") || strings.Contains(errOut, madeUp) {
			t.Errorf("%s: exit %d\n%s", name, code, errOut)
		}
	}
	d.write("req/loop.txt", "-r loop.txt\nleft\n")
	if code, errOut := ask(d.path("req/loop.txt")); code != exitGO {
		t.Errorf("a file that includes itself: exit %d\n%s", code, errOut)
	}
}

func TestEveryPrivateEntryOfALockfileComesFromItsRegistry(t *testing.T) {
	const good = `"resolved":"https://npm.example/r/x.tgz"`
	entry := func(path, more string) string { return `"` + path + `":{"version":"1.0.0",` + more + `}` }
	for _, one := range []struct {
		name, lock string
		want       int
	}{
		{"from its registry", `{"packages":{` + entry("node_modules/@own/x", good) + `}}`, exitPrivate},
		{"from elsewhere", `{"packages":{` + entry("node_modules/@own/x", `"resolved":"https://user:`+madeUp+`@evil.example/x.tgz"`) + `}}`, exitBlock},
		{"deeper", `{"packages":{` + entry("node_modules/a/node_modules/@own/x", `"resolved":"https://evil.example/x.tgz"`) + `}}`, exitBlock},
		{"under an alias", `{"packages":{` + entry("node_modules/x", `"name":"@own/x","resolved":"https://evil.example/x.tgz"`) + `}}`, exitBlock},
		{"behind the alias of a range", `{"packages":{"node_modules/a":{"dependencies":{"x":"npm:@own/x@1"}},` + entry("node_modules/x", `"resolved":"https://evil.example/x.tgz"`) + `}}`, exitBlock},
		{"without an address", `{"packages":{` + entry("node_modules/@own/x", `"dev":true`) + `}}`, exitPrivateAsk},
		{"bundled", `{"packages":{` + entry("node_modules/@own/x", `"inBundle":true`) + `}}`, exitPrivateAsk},
		{"a workspace", `{"packages":{` + entry("node_modules/@own/x", `"link":true`) + `}}`, exitGO},
		{"an old lockfile", `{"dependencies":{"a":{"version":"1.0.0","dependencies":{"@own/x":{"version":"1.0.0","resolved":"https://evil.example/x.tgz"}}}}}`, exitBlock},
		{"public names only", `{"packages":{` + entry("node_modules/left", `"resolved":"https://registry.npmjs.org/l.tgz"`) + `}}`, exitGO},
	} {
		d := managers(t, map[string]string{"npm": "echo https://npm.example/r/"})
		d.private("npm", "@own/*")
		d.write("p/package.json", `{}`)
		d.write("p/package-lock.json", one.lock)
		d.lead.ResultOut = d.path("result.json")
		code, _, errOut := d.run(func(args []string) int {
			return d.NpmProject(map[string]string{"--gate": "install", "--tool": "npm", "--project-dir": d.path("p"), "--class": "install"}, args)
		})
		if code != one.want {
			t.Errorf("%s: exit %d, want %d\n%s", one.name, code, one.want, errOut)
		}
		d.keepsSecret(t, one.name)
	}
}

func TestGoTakesANamespaceFromItsRegistry(t *testing.T) {
	env := func(proxy, private string) string {
		raw, _ := json.Marshal(map[string]string{"GOPROXY": proxy, "GOPRIVATE": private, "GONOPROXY": private})
		return "echo '" + string(raw) + "'"
	}
	for _, one := range []struct {
		name, script string
		want         int
	}{
		{"its proxy first", env("https://npm.example/r,https://proxy.golang.org,direct", ""), exitPrivate},
		{"the public proxy first", env("https://proxy.golang.org,https://npm.example/r", ""), exitBlock},
		{"past every proxy", env("https://npm.example/r", "own.example"), exitBlock},
		{"no answer", "exit 1", exitPrivateAsk},
	} {
		d := managers(t, map[string]string{"go": one.script})
		d.private("go", "own.example/mod")
		code, _, errOut := d.run(d.Package, "own.example/mod/sub@v1.0.0", "--ecosystem", "go", "--gate", "install")
		if code != one.want || slices.ContainsFunc(d.asked, func(s string) bool { return strings.Contains(s, "own.example") }) {
			t.Errorf("%s: exit %d, want %d, asked %q\n%s", one.name, code, one.want, d.asked, errOut)
		}
	}
}
