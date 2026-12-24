package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The gate's tables of options say what each manager takes for a package. This
// check has the real managers contradict them: it runs their commands through
// the compiled gate, with a registry that has every package there is, and
// holds that what a manager fetched is what the gate had audited.
//
//	SAFE_LIVE_MANAGERS="pnpm12=<bin dir> yarn1=<bin dir> uv=<bin dir> ..." \
//	  go test -tags safetest ./cmd/safe-core -run TestRealManagers -v
//
// A label is the manager's name, with a major version where releases differ.
// The managers run in a sandbox: a read-only machine, a home of their own, and
// no network but this registry. SAFE_LIVE_NODE is the directory of the node
// they use.

const (
	liveManagers = "SAFE_LIVE_MANAGERS"
	liveScratch  = "SAFE_LIVE_SCRATCH"
)

// liveRow is one command line. fetched are the packages the manager must
// download, "*" for whatever it does.
type liveRow struct {
	labels, line, fetched string
	// audited are packages the gate must have audited though the manager
	// could not fetch them here.
	audited string
	// refused: the gate must stop the command.
	refused bool
	// project: the packages come from the project's files, which the gate
	// checks with a scan.
	project bool
	// files are the project's; {registry} is the address of the registry.
	files   map[string]string
	environ []string
}

const packageJSON = `{"name":"here","version":"1.0.0","private":true}`

var liveRows = []liveRow{
	{labels: "pnpm yarn bun", line: "add npm-a npm-b@1.0.0", fetched: "npm-a npm-b"},
	{labels: "pnpm yarn bun", line: "add npm-c bad-npm", refused: true},
	{labels: "pnpm yarn bun", line: "install", fetched: "npm-d", project: true, files: map[string]string{"package.json": `{"name":"here","dependencies":{"npm-d":"1.0.0"}}`}},
	{labels: "pnpm yarn bun", line: "create npm-e out", fetched: "create-npm-e"},
	{labels: "pnpm yarn bun", line: "create bad-npm", refused: true},
	{labels: "pnpm yarn bun", line: "add other@npm:npm-f@1.0.0", fetched: "npm-f"},
	{labels: "pnpm bun", line: "i npm-g", fetched: "npm-g"},
	{labels: "pnpm bun", line: "add -g npm-h", fetched: "npm-h"},
	{labels: "pnpm yarn4", line: "dlx npm-i word", fetched: "npm-i"},
	{labels: "pnpm yarn4", line: "dlx --package npm-j npm-j word", fetched: "npm-j"},
	{labels: "pnpm yarn4", line: "dlx bad-npm", refused: true},
	{labels: "pnpm", line: "-r --silent add npm-k", fetched: "npm-k", files: map[string]string{"pnpm-workspace.yaml": "packages: ['.']\n"}},
	{labels: "pnpm", line: "m add bad-npm", refused: true},
	{labels: "pnpm", line: "add --save-dev --reporter append-only npm-l", fetched: "npm-l"},
	{labels: "pnpm", line: "self-update 11.0.0", audited: "pnpm", fetched: "*"},
	{labels: "pnpm", line: "with 11.0.0 add npm-m", audited: "pnpm npm-m", fetched: "*"},
	{labels: "pnpm", line: "add npm-aa", fetched: "npm-aa", files: map[string]string{"pnpm-workspace.yaml": "saveTypes: true\n"}},
	{labels: "pnpm", line: "add npm-ab", fetched: "npm-ab", environ: []string{"pnpm_config_save_types=true"}},
	{labels: "pnpm12", line: "add npm-ac --save-types", refused: true},
	{labels: "pnpm12", line: "add -g npm-ad,npm-ae", fetched: "npm-ad npm-ae"},
	{labels: "pnpm12", line: "add -g npm-af,bad-npm", refused: true},
	{labels: "pnpm12", line: "add pkg:npm/npm-ag@1.0.0", fetched: "npm-ag"},
	{labels: "pnpm12", line: "add yarn", audited: "yarn @yarnpkg/cli-dist", fetched: "*"},
	{labels: "pnpm12", line: "dlx yarn@4.9.0 --version", audited: "@yarnpkg/cli-dist", fetched: "*"},
	{labels: "pnpm12", line: "add crate:crate-f", fetched: "crate-f", files: rustProject},
	{labels: "pnpm12", line: "add crate:bad-crate", refused: true, files: rustProject},
	{labels: "pnpm12", line: "add pypi:py-p", fetched: "py-p", files: pythonProject},
	{labels: "pnpm12", line: "add pypi:bad-py", refused: true, files: pythonProject},
	{labels: "pnpm12", line: "dlx pypi:bad-py", refused: true},
	{labels: "pnpm12", line: "dlx crate:bad-crate", refused: true},
	{labels: "yarn1", line: "global add npm-n", fetched: "npm-n"},
	{labels: "yarn1", line: "add -P npm-p", fetched: "npm-p"},
	{labels: "yarn1", line: "upgrade -S @s npm-q", fetched: "*", files: map[string]string{"package.json": `{"name":"here","dependencies":{"npm-q":"1.0.0"}}`}, project: true},
	{labels: "yarn4", line: "up npm-r", fetched: "npm-r", files: map[string]string{"package.json": `{"name":"here","dependencies":{"npm-r":"1.0.0"}}`}},
	{labels: "yarn4", line: "workspace here add npm-s", fetched: "npm-s"},
	{labels: "yarn4", line: "workspaces foreach -A add npm-t", audited: "npm-t", fetched: "*"},
	{labels: "bun", line: "a npm-u", fetched: "npm-u"},
	{labels: "bun", line: "x npm-v word", fetched: "npm-v"},
	{labels: "bun", line: "x -p npm-w npm-w word", fetched: "npm-w"},
	{labels: "bun", line: "x bad-npm", refused: true},
	{labels: "bun", line: "add --analyze ./x.js", refused: true},

	{labels: "corepack", line: "corepack pnpm@9.9.0 add npm-x", fetched: "pnpm", audited: "pnpm npm-x"},
	{labels: "corepack", line: "corepack yarn@1.9.0 global add npm-x", fetched: "yarn", audited: "yarn npm-x"},
	{labels: "corepack", line: "corepack install -g pnpm@9.8.0", fetched: "pnpm"},
	{labels: "corepack", line: "corepack prepare -o pnpm@9.7.0", fetched: "pnpm"},
	{labels: "corepack", line: "corepack install", fetched: "@yarnpkg/cli-dist", files: map[string]string{"package.json": `{"packageManager":"yarn@4.9.0"}`}},
	{labels: "corepack", line: "corepack yarn@1.6.0 dlx bad-npm", refused: true},

	{labels: "pip", line: "install --target out py-a py-b==1.0.0", fetched: "py-a py-b"},
	{labels: "pip", line: "install --targ out --no-deps py-c", fetched: "py-c"},
	{labels: "pip", line: "install --target out -r req.txt", fetched: "py-d", project: true, files: map[string]string{"req.txt": "py-d\n"}},
	{labels: "pip", line: "install --target out bad-py", refused: true},
	{labels: "pip", line: "install -tout -qqU py-e", fetched: "py-e"},
	{labels: "pip", line: "download -d out py-f", fetched: "py-f"},
	{labels: "pip", line: "download bad-py", refused: true},
	{labels: "pip", line: "wheel -w out py-g", fetched: "py-g"},
	{labels: "pip", line: "lock -o - py-h", fetched: "*", audited: "py-h"},
	{labels: "pip", line: "install --target out --requirements-from-script x.py", fetched: "py-i", files: map[string]string{"x.py": "# /// script\n# dependencies = ['py-i']\n# ///\n"}},
	{labels: "pip", line: "install --target out", fetched: "py-j", project: true, files: map[string]string{"req.txt": "py-j\n"}, environ: []string{"PIP_REQUIREMENT=req.txt"}},
	{labels: "pip", line: "install --target out", refused: true, files: map[string]string{"x.py": "# /// script\n# dependencies = ['bad-py']\n# ///\n"}, environ: []string{"PIP_REQUIREMENTS_FROM_SCRIPT=x.py"}},

	{labels: "uv", line: "pip install --target out py-a py-b==1.0.0", fetched: "py-a py-b"},
	{labels: "uv", line: "pip install --target out bad-py", refused: true},
	{labels: "uv", line: "pip install --targ out py-c", refused: true},
	{labels: "uv", line: "pip install --target out -r req.txt", fetched: "py-d", project: true, files: map[string]string{"req.txt": "py-d\n"}},
	{labels: "uv", line: "pip sync --target out req.txt", fetched: "py-e", project: true, files: map[string]string{"req.txt": "py-e==1.0.0\n"}},
	{labels: "uv", line: "pip install --target out -r x.py", fetched: "py-f", files: map[string]string{"x.py": "# /// script\n# dependencies = ['py-f']\n# ///\n"}},
	{labels: "uv", line: "add py-g --dev", fetched: "py-g", files: map[string]string{"pyproject.toml": "[project]\nname='here'\nversion='1'\nrequires-python='>=3.8'\n"}},
	{labels: "uv", line: "tool install py-h --with py-i", fetched: "py-h py-i"},
	{labels: "uv", line: "tool install --from py-j==1.0.0 py-j", fetched: "py-j"},
	{labels: "uv", line: "tool run py-k@1.0.0 word", fetched: "py-k"},
	{labels: "uv", line: "tool run --from bad-py word", refused: true},
	{labels: "uv", line: "run --no-project --with py-l python -c pass", fetched: "py-l"},
	{labels: "uv", line: "run x.py", fetched: "py-m", files: map[string]string{"x.py": "# /// script\n# dependencies = ['py-m']\n# ///\n"}},
	{labels: "uv", line: "run x.py", refused: true, files: map[string]string{"x.py": "# /// script\n# dependencies = ['bad-py']\n# ///\n"}},
	{labels: "uv", line: "run --script x", fetched: "py-n", files: map[string]string{"x": "# /// script\n# dependencies = ['py-n']\n# ///\n"}},
	{labels: "uv", line: "sync --script x.py", fetched: "py-o", files: map[string]string{"x.py": "# /// script\n# dependencies = ['py-o']\n# ///\n"}},

	{labels: "cargo", line: "install crate-a --root out", fetched: "crate-a"},
	{labels: "cargo", line: "install crate-b@1.0.0 --root out --debug", fetched: "crate-b"},
	{labels: "cargo", line: "install --root out bad-crate", refused: true},
	{labels: "cargo", line: "add crate-c", files: map[string]string{"Cargo.toml": "[package]\nname = 'here'\nversion = '0.1.0'\n", "src/main.rs": "fn main() {}\n"}},
	{labels: "cargo", line: "-q install --root=out --version 1.0.0 crate-d", fetched: "crate-d"},

	{labels: "go", line: "install go.example/a@v1.0.0", fetched: "go.example/a"},
	{labels: "go", line: "install go.example/bad@v1.0.0", refused: true},
	{labels: "go", line: "run go.example/b@v1.0.0 word", fetched: "go.example/b"},
	{labels: "go", line: "get go.example/c@v1.0.0", fetched: "go.example/c", files: map[string]string{"go.mod": "module here\n\ngo 1.21\n"}},
	{labels: "go", line: "mod download go.example/d@v1.0.0", fetched: "go.example/d"},
	{labels: "go", line: "get go.example/bad", refused: true, files: map[string]string{"go.mod": "module here\n\ngo 1.21\n"}},
}

var (
	rustProject = map[string]string{
		"pnpm-workspace.yaml": "cargo:\n  enabled: true\nregistries:\n  '{registry}/cargo/index/':\n    ecosystem: cargo\n",
		"Cargo.toml":          "[package]\nname = 'here'\nversion = '0.1.0'\n", "src/main.rs": "fn main() {}\n",
	}
	pythonProject = map[string]string{
		"pnpm-workspace.yaml": "python:\n  enabled: true\nregistries:\n  '{registry}/pypi/simple/':\n    ecosystem: pypi\n",
		"pyproject.toml":      "[project]\nname='here'\nversion='1'\nrequires-python='>=3.8'\n",
	}
)

func TestRealManagers(t *testing.T) {
	managers := os.Getenv(liveManagers)
	if managers == "" {
		t.Skip("no manager is named in " + liveManagers)
	}
	if os.Getenv(liveScratch) == "" {
		inSandbox(t)
		return
	}
	l := newLive(t)
	for _, entry := range strings.Fields(managers) {
		label, bin, _ := strings.Cut(entry, "=")
		for i, row := range liveRows {
			if slices.ContainsFunc(strings.Fields(row.labels), func(name string) bool { return strings.HasPrefix(label, name) }) {
				t.Run(fmt.Sprintf("%s/%d_%s", label, i, row.line), func(t *testing.T) {
					t.Parallel()
					l.check(t, label, bin, row)
				})
			}
		}
		for _, help := range optionHelp[strings.TrimRight(label, "0123456789")] {
			l.options(t, label, bin, help)
		}
	}
}

// inSandbox runs this test again where a manager can harm nothing and reach
// nobody.
func inSandbox(t *testing.T) {
	scratch := t.TempDir()
	if err := os.MkdirAll(scratch+"/bin", 0o755); err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	// The test binary holds the whole program: under this name it is the gate.
	for name, content := range map[string][]byte{
		"bin/safe":       self,
		"bin/safe.bash":  []byte("exit 1\n"), // a test build takes its port only beside this file
		"bin/safe-audit": []byte(liveAuditor),
		"bin/safe-roots": []byte(fmt.Sprintf("schema=1\nhome=%[1]s/home\nconfig=%[1]s/config\ndata=%[1]s/data\nbin=%[1]s/bin\ncompletions=%[1]s/c\ncache=%[1]s/cache\nzshrc=%[1]s/zshrc\n", scratch)),
		// The lanes replace the manager's own command. This is about the gate.
		"config/run/config.json": []byte(`{"install":{"project_lane":false}}`),
	} {
		os.MkdirAll(filepath.Dir(scratch+"/"+name), 0o755)
		if err := os.WriteFile(scratch+"/"+name, content, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--bind", scratch, scratch,
		"--unshare-net", "--unshare-pid", "--die-with-parent", "--chdir", scratch, "--setenv", liveScratch, scratch, "--",
		scratch + "/bin/safe", "-test.run=^TestRealManagers$", "-test.v", "-test.parallel=8", "-test.timeout=20m"}
	cmd := exec.Command("bwrap", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Error(err)
	}
}

const liveAuditor = `#!/usr/bin/bash
out= last=
for a; do [ "$last" = --result-out ] && out=$a; last=$a; done
case " $* " in
*" effective-sources "*) echo implicit-default; exit 0 ;;
*" record-installed "*) exit 0 ;;
esac
printf '%s\n' "$*" >>"$LIVE_LOG"
[ -z "$out" ] || printf '{"audit_totals":{"critical":0,"by_ecosystem":{}},"tool_status":{},"ecosystem_audits":{}}' >"$out"
case "$*" in *bad*package-audit*|*package-audit*bad*) exit 20 ;; esac
exit 0
`

// live is the machine inside the sandbox.
type live struct {
	scratch, node string
	server        *httptest.Server
	mu            sync.Mutex
	// downloads are the packages each command fetched.
	downloads map[string][]string
	turn      int
}

func newLive(t *testing.T) *live {
	l := &live{scratch: os.Getenv(liveScratch), node: os.Getenv("SAFE_LIVE_NODE"), downloads: map[string][]string{}}
	l.server = httptest.NewServer(http.HandlerFunc(l.serve))
	t.Cleanup(l.server.Close)
	return l
}

// session is what one command did.
type session struct {
	code             int
	said             string
	audited, fetched []string
}

func (l *live) run(t *testing.T, label, bin string, words []string, files map[string]string, environ []string) session {
	t.Helper()
	l.mu.Lock()
	l.turn++
	id := fmt.Sprintf("r%d", l.turn)
	l.mu.Unlock()
	dir := l.scratch + "/" + id
	defer func() {
		// Go leaves its modules read-only.
		exec.Command("chmod", "-R", "u+w", dir).Run()
		os.RemoveAll(dir)
	}()
	tool := strings.TrimRight(label, "0123456789")
	if tool == "corepack" || tool == "vp" {
		tool, words = words[0], words[1:]
	}
	registry := l.server.URL + "/" + id
	home := dir + "/home"
	write := func(name, content string) {
		if err := os.MkdirAll(filepath.Dir(dir+"/"+name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dir+"/"+name, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("home/.npmrc", "registry="+registry+"/npm/\n")
	write("home/.cargo/config.toml", "[source.crates-io]\nreplace-with = 'here'\n[source.here]\nregistry = 'sparse+"+registry+"/cargo/index/'\n")
	write("log", "")
	if manifest := map[string]string{"pnpm": packageJSON, "yarn": packageJSON, "bun": packageJSON}[tool]; manifest != "" {
		write("work/package.json", manifest)
	}
	write("work/.keep", "")
	if label == "yarn4" {
		write("work/yarn.lock", "")
	}
	for name, content := range files {
		write("work/"+name, strings.ReplaceAll(content, "{registry}", registry))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, l.scratch+"/bin/safe", append([]string{"gate", tool, "--"}, words...)...)
	cmd.Dir = dir + "/work"
	cmd.Env = append([]string{
		"PATH=" + bin + ":" + l.node + ":/usr/bin:/bin:" + home + "/pnpm:" + home + "/pnpm/bin", "HOME=" + home, "TMPDIR=/tmp", "LANG=C.UTF-8", "CI=1",
		"LIVE_LOG=" + dir + "/log",
		"npm_config_registry=" + registry + "/npm/", "YARN_NPM_REGISTRY_SERVER=" + registry + "/npm", "YARN_UNSAFE_HTTP_WHITELIST=127.0.0.1",
		"YARN_ENABLE_TELEMETRY=0", "YARN_ENABLE_IMMUTABLE_INSTALLS=0", "BUN_CONFIG_REGISTRY=" + registry + "/npm/", "PNPM_HOME=" + home + "/pnpm",
		"COREPACK_NPM_REGISTRY=" + registry + "/npm", "COREPACK_INTEGRITY_KEYS=0", "COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"PIP_INDEX_URL=" + registry + "/pypi/simple/", "PIP_DISABLE_PIP_VERSION_CHECK=1", "UV_DEFAULT_INDEX=" + registry + "/pypi/simple/",
		"UV_PYTHON=/usr/bin/python3", "UV_PYTHON_DOWNLOADS=never",
		"GOPROXY=" + registry + "/go", "GONOSUMDB=*", "GOSUMDB=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOCACHE=" + l.scratch + "/gocache",
	}, environ...)
	if label == "yarn4" {
		cmd.Env = append(cmd.Env, "YARN_NPM_MINIMAL_AGE_GATE=0")
	}
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr = &said, &said
	cmd.Run()
	s := session{code: cmd.ProcessState.ExitCode(), said: said.String()}
	log, _ := os.ReadFile(dir + "/log")
	for line := range strings.Lines(string(log)) {
		if _, rest, ok := strings.Cut(strings.TrimSpace(line), "package-audit "); ok {
			spec, _, _ := strings.Cut(rest, " --")
			if at := strings.LastIndexByte(spec, '@'); at > 0 {
				spec = spec[:at]
			}
			s.audited = append(s.audited, spec)
		}
	}
	l.mu.Lock()
	s.fetched = l.downloads[id]
	l.mu.Unlock()
	return s
}

func (l *live) check(t *testing.T, label, bin string, row liveRow) {
	s := l.run(t, label, bin, strings.Fields(row.line), row.files, row.environ)
	report := func(what string) {
		t.Errorf("%s\n  status %d, audited %q, fetched %q\n%s", what, s.code, s.audited, s.fetched, s.said)
	}
	if row.refused {
		if !strings.Contains(s.said, "safe: BLOCKED") || len(s.fetched) > 0 {
			report("the gate must stop this")
		}
		return
	}
	for _, name := range s.fetched {
		if !row.project && !slices.Contains(s.audited, name) {
			report(name + " was fetched without an audit")
		}
	}
	for _, name := range strings.Fields(row.audited) {
		if !slices.Contains(s.audited, name) {
			report(name + " must be audited")
		}
	}
	if row.fetched == "*" {
		return
	}
	for _, name := range strings.Fields(row.fetched) {
		if !slices.Contains(s.fetched, name) {
			report(name + " was not fetched: this session proves nothing")
		}
	}
}

// optionHelp are the commands whose every option is tried before a package:
// the words of the command, how its options are listed, and what comes after.
var optionHelp = map[string][]struct{ command, help, last string }{
	"pnpm":  {{"add", "help add", "npm-last"}, {"dlx", "help dlx", "npm-last"}, {"install", "help install", "npm-last"}, {"update", "help update", "npm-last"}},
	"yarn":  {{"add", "add --help", "npm-last"}},
	"bun":   {{"add", "add --help", "npm-last"}, {"x", "x --help", "npm-last"}, {"update", "update --help", "npm-last"}},
	"uv":    {{"pip install --target out", "help pip install", "py-last"}, {"tool install", "help tool install", "py-last"}, {"tool run", "help tool run", "py-last"}, {"add", "help add", "py-last"}},
	"pip":   {{"install --target out", "install --help", "py-last"}, {"download", "download --help", "py-last"}, {"wheel", "wheel --help", "py-last"}},
	"cargo": {{"install --root out", "install --help", "crate-last"}},
}

var optionName = regexp.MustCompile(`(?m)(?:^\s*|[ ,\[|])(--?[A-Za-z][A-Za-z0-9-]*)`)

// options puts each option of a command before two words. When the option
// takes the first as its value the manager fetches one package, else two. The
// gate must have audited what it did fetch.
func (l *live) options(t *testing.T, label, bin string, of struct{ command, help, last string }) {
	tool := strings.TrimRight(label, "0123456789")
	ask := exec.Command(bin+"/"+tool, strings.Fields(of.help)...)
	ask.Dir = l.scratch
	ask.Env = []string{"PATH=" + bin + ":" + l.node + ":/usr/bin:/bin", "HOME=" + l.scratch + "/home", "NO_COLOR=1", "COLUMNS=200", "PAGER=cat", "UV_NO_PAGER=1"}
	text, _ := ask.CombinedOutput()
	var names []string
	for _, found := range optionName.FindAllStringSubmatch(string(text), -1) {
		if name := found[1]; !slices.Contains(names, name) && name != "--help" && name != "-h" && name != "--version" && name != "-V" {
			names = append(names, name)
		}
	}
	if len(names) < 5 {
		t.Errorf("%s %s: no options in %q", label, of.help, text)
	}
	files := map[string]string{"pyproject.toml": "[project]\nname='here'\nversion='1'\nrequires-python='>=3.8'\n"}
	for _, name := range names {
		t.Run(fmt.Sprintf("%s/%s_%s", label, of.command, name), func(t *testing.T) {
			t.Parallel()
			word := strings.TrimSuffix(of.last, "last") + "word"
			s := l.run(t, label, bin, append(strings.Fields(of.command), name, word, of.last), files, nil)
			for _, fetched := range s.fetched {
				if !slices.Contains(s.audited, fetched) {
					t.Errorf("%s was fetched without an audit\n  status %d, audited %q, fetched %q\n%s", fetched, s.code, s.audited, s.fetched, s.said)
				}
			}
			if _, why, stopped := strings.Cut(s.said, "safe: BLOCKED"); stopped {
				t.Logf("the gate stops it:%s", why)
			}
		})
	}
}

// --- a registry that has every package ----------------------------------------

func (l *live) serve(w http.ResponseWriter, r *http.Request) {
	id, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	kind, path, _ := strings.Cut(path, "/")
	base := l.server.URL + "/" + id
	got := func(name string) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !slices.Contains(l.downloads[id], name) {
			l.downloads[id] = append(l.downloads[id], name)
		}
	}
	switch kind {
	case "npm":
		serveNpm(w, base+"/npm", path, got)
	case "pypi":
		servePython(w, base+"/pypi", path, got)
	case "cargo":
		serveCargo(w, base+"/cargo", path, got)
	case "go":
		serveGo(w, r, path, got)
	default:
		http.NotFound(w, r)
	}
}

func answerJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(value)
}

func tarball(files map[string]string) []byte {
	var out bytes.Buffer
	packed := gzip.NewWriter(&out)
	tape := tar.NewWriter(packed)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		tape.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(files[name])), ModTime: time.Unix(1e9, 0)})
		io.WriteString(tape, files[name])
	}
	tape.Close()
	packed.Close()
	return out.Bytes()
}

func archive(files map[string]string, order ...string) []byte {
	var out bytes.Buffer
	packed := zip.NewWriter(&out)
	for _, name := range order {
		file, _ := packed.Create(name)
		io.WriteString(file, files[name])
	}
	packed.Close()
	return out.Bytes()
}

// npmVersions: a manager of its own has a version for each number asked of
// it, since corepack and pnpm ask for exact ones.
func npmVersions(name string) []string {
	switch name {
	case "pnpm", "yarn", "@yarnpkg/cli-dist":
		return []string{"1.6.0", "1.9.0", "4.9.0", "9.7.0", "9.8.0", "9.9.0", "11.0.0"}
	}
	return []string{"1.0.0", "2.0.0"}
}

func npmArchive(name, version string) []byte {
	short := name[strings.LastIndexByte(name, '/')+1:]
	manifest, _ := json.Marshal(npmManifest(name, version))
	program := "#!/usr/bin/env node\nconsole.log('ran " + name + "')\n"
	files := map[string]string{"package/package.json": string(manifest), "package/" + short + ".js": program}
	for _, file := range []string{"bin/pnpm.cjs", "bin/pnpm.mjs", "bin/pnpx.cjs", "bin/yarn.js"} {
		files["package/"+file] = program
	}
	return tarball(files)
}

func npmManifest(name, version string) map[string]any {
	short := name[strings.LastIndexByte(name, '/')+1:]
	return map[string]any{"name": name, "version": version, "bin": map[string]string{short: short + ".js"}}
}

func serveNpm(w http.ResponseWriter, base, path string, got func(string)) {
	name, file, tarball := strings.Cut(path, "/-/")
	if tarball {
		version := strings.TrimSuffix(file[strings.LastIndexByte(file, '-')+1:], ".tgz")
		got(name)
		w.Write(npmArchive(name, version))
		return
	}
	if strings.HasPrefix(name, "-/") {
		http.Error(w, "{}", http.StatusNotFound)
		return
	}
	// "<name>/<version>" is one release, "<name>" all of them.
	one := ""
	if at := strings.LastIndexByte(name, '/'); at > 0 && !(name[0] == '@' && strings.Count(name, "/") == 1) {
		name, one = name[:at], name[at+1:]
	}
	versions, published := map[string]any{}, map[string]string{"created": "2020-01-01T00:00:00.000Z", "modified": "2020-01-01T00:00:00.000Z"}
	all := npmVersions(name)
	for _, version := range all {
		raw := npmArchive(name, version)
		sum, short := sha512.Sum512(raw), sha1.Sum(raw)
		manifest := npmManifest(name, version)
		manifest["dist"] = map[string]any{
			"tarball": base + "/" + name + "/-/" + name[strings.LastIndexByte(name, '/')+1:] + "-" + version + ".tgz",
			"shasum":  hex.EncodeToString(short[:]), "integrity": "sha512-" + base64.StdEncoding.EncodeToString(sum[:]),
		}
		versions[version], published[version] = manifest, "2020-01-01T00:00:00.000Z"
	}
	latest := all[len(all)-1]
	if one != "" {
		if one == "latest" {
			one = latest
		}
		answerJSON(w, versions[one])
		return
	}
	answerJSON(w, map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": versions, "time": published})
}

func wheel(name, version string) []byte {
	module := strings.ReplaceAll(name, "-", "_")
	info := module + "-" + version + ".dist-info/"
	files := map[string]string{
		module + ".py":            "def main():\n    print('ran " + name + "')\n",
		info + "METADATA":         "Metadata-Version: 2.1\nName: " + name + "\nVersion: " + version + "\n",
		info + "WHEEL":            "Wheel-Version: 1.0\nGenerator: live\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
		info + "entry_points.txt": "[console_scripts]\n" + name + " = " + module + ":main\n",
	}
	order := []string{module + ".py", info + "METADATA", info + "WHEEL", info + "entry_points.txt"}
	record := ""
	for _, file := range order {
		sum := sha256.Sum256([]byte(files[file]))
		record += fmt.Sprintf("%s,sha256=%s,%d\n", file, base64.RawURLEncoding.EncodeToString(sum[:]), len(files[file]))
	}
	files[info+"RECORD"] = record + info + "RECORD,,\n"
	return archive(files, append(order, info+"RECORD")...)
}

func servePython(w http.ResponseWriter, base, path string, got func(string)) {
	if file, ok := strings.CutPrefix(path, "files/"); ok {
		parts := strings.Split(file, "-")
		if len(parts) < 2 {
			http.Error(w, "", http.StatusNotFound)
			return
		}
		name := strings.ReplaceAll(parts[0], "_", "-")
		got(name)
		w.Write(wheel(name, parts[1]))
		return
	}
	name := strings.Trim(strings.TrimPrefix(path, "simple/"), "/")
	var files []map[string]any
	for _, version := range []string{"1.0.0", "2.0.0"} {
		file, raw := strings.ReplaceAll(name, "-", "_")+"-"+version+"-py3-none-any.whl", wheel(name, version)
		files = append(files, map[string]any{"filename": file, "url": base + "/files/" + file, "size": len(raw),
			"hashes": map[string]string{"sha256": fmt.Sprintf("%x", sha256.Sum256(raw))}, "upload-time": "2020-01-01T00:00:00Z"})
	}
	w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
	json.NewEncoder(w).Encode(map[string]any{"meta": map[string]string{"api-version": "1.1"}, "name": name, "versions": []string{"1.0.0", "2.0.0"}, "files": files})
}

func crate(name, version string) []byte {
	root := name + "-" + version + "/"
	return tarball(map[string]string{
		root + "Cargo.toml":  "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\nedition = \"2021\"\n",
		root + "src/main.rs": "fn main() {}\n",
	})
}

func serveCargo(w http.ResponseWriter, base, path string, got func(string)) {
	if file, ok := strings.CutPrefix(path, "dl/"); ok {
		name, version, _ := strings.Cut(file, "/")
		got(name)
		w.Write(crate(name, strings.TrimSuffix(version, "/download")))
		return
	}
	if path == "index/config.json" {
		answerJSON(w, map[string]string{"dl": base + "/dl/{crate}/{version}/download"})
		return
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	for _, version := range []string{"1.0.0", "2.0.0"} {
		line, _ := json.Marshal(map[string]any{"name": name, "vers": version, "deps": []any{}, "cksum": fmt.Sprintf("%x", sha256.Sum256(crate(name, version))), "features": map[string]any{}, "yanked": false})
		w.Write(append(line, '\n'))
	}
}

func serveGo(w http.ResponseWriter, r *http.Request, path string, got func(string)) {
	module, ask, ok := strings.Cut(path, "/@")
	if !ok || strings.Count(module, "/") != 1 {
		http.NotFound(w, r)
		return
	}
	const version = "v1.0.0"
	mod := "module " + module + "\n\ngo 1.21\n"
	switch ask {
	case "v/list":
		fmt.Fprintln(w, version)
	case "latest", "v/" + version + ".info":
		answerJSON(w, map[string]string{"Version": version, "Time": "2020-01-01T00:00:00Z"})
	case "v/" + version + ".mod":
		io.WriteString(w, mod)
	case "v/" + version + ".zip":
		got(module)
		root := module + "@" + version + "/"
		w.Write(archive(map[string]string{root + "go.mod": mod, root + "main.go": "package main\n\nfunc main() {}\n"}, root+"go.mod", root+"main.go"))
	default:
		http.NotFound(w, r)
	}
}
