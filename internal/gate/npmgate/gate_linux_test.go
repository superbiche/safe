package npmgate

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

const childVariable = "SAFE_NPM_GATE_TEST_ROOT"

// The gate ends by replacing its process, so the test binary plays it.
func TestMain(m *testing.M) {
	root := os.Getenv(childVariable)
	if root == "" {
		os.Exit(m.Run())
	}
	os.Unsetenv(childVariable)
	g := gate.New(&host.Host{
		Name: "safe", Dir: root + "/bin", Caller: callerenv.Capture(os.Environ()),
		Roots: roots.Roots{Home: root + "/home", Config: root + "/config", Data: root + "/data", Bin: root + "/bin", Cache: root + "/cache", Source: "record"},
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	})
	g.Tools["npm"] = Run
	if reply, err := os.ReadFile(root + "/lane"); err == nil {
		g.Lane = func(g *gate.Gate, args []string) gate.LaneResult {
			switch string(reply) {
			case "handover":
				return gate.LaneResult{HandOver: true}
			case "unresolved":
				return gate.LaneResult{Unresolved: true}
			}
			fmt.Println("lane", strings.Join(args, " "))
			return gate.LaneResult{Code: 7}
		}
	}
	os.Exit(g.Dispatch("npm", os.Args[1:]))
}

// machine has an auditor that passes everything but "bad", and an npm that
// prints the command it was started for and answers the gate's questions.
type machine struct {
	*testing.T
	root string
	env  []string
}

const auditor = `#!/bin/sh
root=${0%/bin/*}
case "$1" in effective-sources) echo implicit-default; exit 0 ;; esac
while [ $# -gt 0 ]; do case "$1" in
package-audit) echo "$2" >>"$root/audited"; case "$2" in *bad*) exit 10 ;; esac; exit 0 ;;
repo-audit) echo scan >>"$root/audited" ;;
--result-out) [ ! -e "$root/scan" ] || cat "$root/scan" >"$2" ;;
esac; shift; done
exit 0
`

const npm = `#!/bin/sh
root=${0%/*/*}
case "$1 $2" in
"--version ") cat "$root/npm-version"; exit ;;
"root --global") echo "$root/global"; exit ;;
"config list")
  for a; do case "$a" in --cache=*) cache=${a#--cache=} ;; --json) json=1 ;; esac; done
  pwd >>"$root/asked"
  [ ! -e "$root/no-answer" ] || exit 1
  value=false; grep -qs '^ignore-scripts=true' "$HOME/.npmrc" "$root/npmrc" && value=true
  if [ "$json" ]; then
    printf '{"ignore-scripts":%s,"userconfig":"%s/.npmrc","globalconfig":"%s/npmrc"}\n' "$value" "$HOME" "$root"
  else
    printf '; "user" config from %s/.npmrc\n\n; "cli" config from command line options\n\ncache = "%s"\n' "$HOME" "$cache"
  fi
  exit ;;
esac
echo "npm $*"
env | grep -i '^npm_config' | sort
exit 0
`

const scanned = `{"schema_version":1,"audit_totals":{"critical":0},"tool_status":{},"ecosystem_audits":[]}`

func newMachine(t *testing.T) *machine {
	m := &machine{T: t, root: t.TempDir()}
	m.program("bin/safe-audit", auditor)
	m.program("node/npm", npm)
	m.file("npm-version", "12.2.3\n")
	m.file("home/.npmrc", "fund=false\n")
	m.file("config/run/config.json", `{"install":{"project_lane":false}}`)
	m.file("scan", scanned)
	m.file("project/package.json", `{"name":"p","allowScripts":{"kept":true}}`)
	m.env = []string{"PATH=" + m.root + "/node:/usr/bin:/bin", "HOME=" + m.root + "/home"}
	return m
}

func (m *machine) file(name, content string) {
	m.Helper()
	path := filepath.Join(m.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		m.Fatal(err)
	}
}

func (m *machine) program(name, content string) {
	m.Helper()
	m.file(name, content)
	if err := os.Chmod(filepath.Join(m.root, name), 0o755); err != nil {
		m.Fatal(err)
	}
}

// taken returns what a program wrote in a file, and removes it.
func (m *machine) taken(name string) string {
	path := filepath.Join(m.root, name)
	raw, _ := os.ReadFile(path)
	os.Remove(path)
	return strings.Join(strings.Fields(string(raw)), " ")
}

func (m *machine) command(args string, env ...string) *exec.Cmd {
	exe, _ := os.Executable()
	cmd := exec.Command(exe, strings.Fields(args)...)
	cmd.Dir = m.root + "/project"
	cmd.Env = append(append(append([]string{}, m.env...), env...), childVariable+"="+m.root)
	return cmd
}

type result struct {
	code      int
	out, last string
	audited   string
}

// run is a command in a session without the operator.
func (m *machine) run(args string, env ...string) result {
	m.Helper()
	cmd := m.command(args, env...)
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	cmd.Run()
	lines := strings.Split(strings.TrimSpace(errs.String()), "\n")
	return result{cmd.ProcessState.ExitCode(), out.String(), lines[len(lines)-1], m.taken("audited")}
}

// typed is a command at a terminal where the operator types.
func (m *machine) typed(typed, args string) (code int, screen string) {
	m.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	var unlock, number int32
	for _, call := range []struct {
		request uintptr
		value   *int32
	}{{syscall.TIOCSPTLCK, &unlock}, {syscall.TIOCGPTN, &number}} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), call.request, uintptr(unsafe.Pointer(call.value))); errno != 0 {
			m.Fatal(errno)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Fatal(err)
	}
	cmd := m.command(args)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		m.Fatal(err)
	}
	slave.Close()
	io.WriteString(master, typed)
	seen := make(chan string, 1)
	go func() {
		var text bytes.Buffer
		io.Copy(&text, master)
		seen <- strings.ReplaceAll(text.String(), "\r\n", "\n")
	}()
	hung := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	cmd.Wait()
	hung.Stop()
	select {
	case screen = <-seen:
	case <-time.After(10 * time.Second):
		m.Fatal("the terminal stayed open")
	}
	return cmd.ProcessState.ExitCode(), screen
}

func (m *machine) expect(args string, code int, audited, last string, env ...string) result {
	m.Helper()
	r := m.run(args, env...)
	if r.code != code || r.audited != audited || !strings.Contains(r.last, last) {
		m.Errorf("npm %s: %d, audited %q, %q; want %d, %q, %q", args, r.code, r.audited, r.last, code, audited, last)
	}
	if started := strings.Contains(r.out, "npm "+args+"\n"); started != (code == 0) {
		m.Errorf("npm %s: started %t\n%s", args, started, r.out)
	}
	return r
}

func TestTheOrdinaryGateAuditsWhatNpmInstalls(t *testing.T) {
	m := newMachine(t)
	const off = "the closure is not judged on this route"
	m.expect("install a@1.0.0 b", 0, "scan a@1.0.0 b", off)
	m.expect("--loglevel info i --save-dev a", 0, "scan a", off)
	m.expect("ci", 0, "scan", off)
	m.expect("update a", 0, "scan a", off)
	m.expect("dedupe", 0, "scan", off)
	m.expect("prune", 0, "scan", off)
	m.expect("install-test a", 0, "scan a", "")
	m.expect("install -g a@1.0.0", 0, "a@1.0.0", "")
	m.expect("install bad", 100, "scan bad", "WARN")
	m.expect("prune --global", 100, "", "retry without --global")
	m.expect("install --ignore-scripts=false a", 100, "", "overrides the operator's script policy")
	m.expect("exec a@1.0.0", 0, "a@1.0.0", "")
	m.expect("exec bad", 100, "bad", "WARN")
	m.expect("--package=a exec b", 100, "", "written before the verb")
	m.expect("view a", 0, "", "")
	m.expect("install --json=a", 100, "", "as a separate argument")
}

// The project a command changes is the one that is judged, however its
// directory is written.
func TestTheProjectOfThePrefixIsScanned(t *testing.T) {
	m := newMachine(t)
	m.program("bin/safe-audit", strings.Replace(auditor, "echo scan", `echo "$2"`, 1))
	m.file("project/dir/package.json", "{}")
	for _, args := range []string{"install --prefix=dir ok", "install --prefix dir ok", "install -C dir ok", "install -C=dir ok", "-C=dir install ok",
		"install --prefi dir ok", "install -EC dir ok", "install --EC=dir ok"} {
		m.expect(args, 0, "dir ok", "")
	}
	m.expect("install ok", 0, ". ok", "")
}

func TestTheLaneDecidesProjectCommandsUnlessTheOperatorTurnedItOff(t *testing.T) {
	m := newMachine(t)
	for _, config := range []string{"", "{}", `{"install":{"project_lane":"false"}}`, `{"install":{"project_lane":false}}{}`} {
		m.file("config/run/config.json", config)
		if r := m.run("install a"); r.code != 100 || !strings.Contains(r.last, "the project lane is not part of this program") {
			t.Errorf("%q: without a lane: %d %s", config, r.code, r.last)
		}
		m.file("lane", "judge")
		for _, args := range []string{"install a", "ci", "up", "dedupe"} {
			if r := m.run(args); r.code != 7 || r.out != "lane "+args+"\n" || r.audited != "" {
				t.Errorf("%q: %s: %+v", config, args, r)
			}
		}
		os.Remove(m.root + "/lane")
	}
	m.file("lane", "handover")
	m.expect("install a", 0, "scan a", "")
	m.expect("prune", 0, "scan", "")
	m.expect("install-test a", 0, "scan a", "npm install-test [lane: one-shot, its test phase runs project code]")
	m.file("lane", "unresolved")
	m.expect("dedup", 0, "", "")
	m.expect("clean", 0, "scan", "")
}

func TestAuditFixInstallsOnlyThroughTheGate(t *testing.T) {
	m := newMachine(t)
	const way = "to allow: run npm audit fix --package-lock-only, then npm ci"
	m.expect("audit fix", 100, "", way)
	m.expect("audit fix --force", 100, "", way)
	m.expect("audit fix --package-lock-only=false", 100, "", way)
	for _, args := range []string{"audit", "audit --json", "audit signatures", "audit fix --package-lock-only", "audit fix --dry-run", "audit fix --help"} {
		m.expect(args, 0, "", "")
	}
	if code, screen := m.typed("y\n", "audit fix"); code != 0 || !strings.Contains(screen, "npm audit fix\n") {
		t.Errorf("accepted: %d %s", code, screen)
	}
	if code, screen := m.typed("\n", "audit fix"); code != 100 || !strings.Contains(screen, "operator declined") {
		t.Errorf("declined: %d %s", code, screen)
	}
}

func TestInitAuditsTheInitializerItRuns(t *testing.T) {
	for word, want := range map[string]string{
		"vite": "create-vite", "vite@5.0.0": "create-vite@5.0.0", "@s": "@s/create", "@s@1.0.0": "@s/create@1.0.0",
		"@s/x": "@s/create-x", "@s/x@2": "@s/create-x@2", "x@npm:evil@1": "create-x@npm:evil@1",
		"user/repo": "user/repo", "./dir": "./dir", "https://h/x.tgz": "https://h/x.tgz", "": "", "@": "@/create", "@s/": "@s/",
	} {
		if got := gate.Initializer(word); got != want {
			t.Errorf("%s: %s, want %s", word, got, want)
		}
	}
	m := newMachine(t)
	m.expect("init -y", 0, "", "")
	m.expect("init", 0, "", "")
	m.expect("create vite@5.0.0 app -- --template react", 0, "create-vite@5.0.0", "")
	m.expect("create vite@5.0.0 app --template=react", 0, "create-vite@5.0.0", "")
	m.expect("innit x@npm:other@1.0.0", 0, "other@1.0.0", "")
	m.expect("init bad", 100, "create-bad", "WARN")
	m.expect("init --frobnicate=bad", 100, "", "is not one the gate knows")
	m.expect("init -w packages/a -y", 0, "scan", "")
}

func TestLinkAuditsWhatItInstallsGlobally(t *testing.T) {
	m := newMachine(t)
	m.file("global/here/package.json", "{}")
	m.file("global/@s/here/package.json", "{}")
	m.file("project/dir/package.json", "{}")
	m.expect("link", 0, "", "")
	m.expect("link ./dir", 0, "", "")
	m.expect("ln here @s/here", 0, "", "")
	m.expect("link here a@1.0.0", 0, "a@1.0.0", "")
	m.expect("link bad", 100, "bad", "WARN")
	m.expect("link ./no-such-dir-bad", 100, "./no-such-dir-bad", "")
	m.expect("link ../project/../../bad", 100, "../project/../../bad", "")
}

func TestASessionDoesNotChangeTheOperatorsConfiguration(t *testing.T) {
	m := newMachine(t)
	for _, args := range []string{
		"config set ignore-scripts false", "set ignore-scripts=false", "config set fund=true ignore-scripts=false", "c set registry https://r.example/",
		"config set @s:registry=https://r.example/", "config set //r.example/:_authToken=secret", "config set userconfig /dev/null", "config delete ignore-scripts",
		"config rm registry", "config edit", "config fix", "config set ignore-scripts", "config set ignore-scripts=false -g", "set ignore-scripts=false --location=user",
		"conf set allow-scripts=x",
	} {
		if r := m.expect(args, 102, "", "the operator's own npm configuration"); strings.Contains(r.last, "secret") {
			t.Errorf("%s shows a value: %s", args, r.last)
		}
	}
	for _, args := range []string{
		"config get registry", "config ls", "config", "config set fund false", "config set ignore-scripts true", "set ignore-scripts=true",
		"config set ignore-scripts=false --location=project", "config delete fund",
	} {
		m.expect(args, 0, "", "")
	}
	m.expect("config set ignore-scripts=false --location=project", 102, "", "own npm configuration", "npm_config_global=true")
	if code, screen := m.typed("", "config set ignore-scripts false"); code != 0 || strings.Contains(screen, "[y/N]") {
		t.Errorf("the operator: %d %s", code, screen)
	}
}

const held = ignoreScripts + "=true\n"

func TestAProjectDoesNotWidenTheOperatorsScriptPolicy(t *testing.T) {
	m := newMachine(t)
	// Nothing stands above the operator's configuration: npm reads it itself.
	if r := m.expect("install a", 0, "scan a", ""); strings.Contains(r.out, ignoreScripts) || m.taken("asked") != "" {
		t.Errorf("asked without a reason: %s", r.out)
	}
	m.file("home/.npmrc", "ignore-scripts=true\n")
	m.file("project/.npmrc", "ignore-scripts=false\n")
	for _, args := range []string{"install a", "ci", "update", "prune"} {
		if r := m.run(args); !strings.Contains(r.out, held) {
			t.Errorf("%s runs with the project's policy: %s", args, r.out)
		}
	}
	os.Remove(m.root + "/project/.npmrc")
	for _, r := range []result{
		m.run("install --userconfig /dev/null a"), m.run("ci", "npm_config_userconfig=/dev/null"), m.run("ci", "HOME=/nonexistent"), m.run("rebuild"),
	} {
		if !strings.Contains(r.out, held) {
			t.Errorf("the operator's policy is not held: %+v", r)
		}
	}
	m.file("home/.npmrc", "fund=false\n")
	m.file("project/.npmrc", "ignore-scripts=false\n")
	if r := m.run("install a"); strings.Contains(r.out, ignoreScripts) {
		t.Errorf("held against the operator's own policy: %s", r.out)
	}
	m.file("no-answer", "")
	if r := m.run("rebuild"); !strings.Contains(r.out, held) || !strings.Contains(r.last, "config query failed") {
		t.Errorf("no answer: %+v", r)
	}
}

func TestTheCallersEnvironmentOnlyNarrowsTheScriptPolicy(t *testing.T) {
	m := newMachine(t)
	for env, want := range map[string]string{
		"npm_config_ignore_scripts=false": "", "NPM_CONFIG_IGNORE-SCRIPTS=0": "", "npm_config_allow_scripts=x": "", "npm_config_ignore_scripts= ": "",
		"NPM_CONFIG_ignore-scripts= TRUE ":               held,
		"npm_config_dangerously_allow_all_scripts=true":  "",
		"npm_config_dangerously-allow-all-scripts=false": "npm_config_dangerously_allow_all_scripts=false\n",
		"npm_config_strict_allow_scripts=true":           "npm_config_strict_allow_scripts=true\n",
	} {
		if r := m.run("install -g a", env); r.out != "npm install -g a\n"+want {
			t.Errorf("%s: %s", env, r.out)
		}
	}
	if r := m.run("rebuild", "npm_config_ignore_scripts=false"); !strings.Contains(r.last, "ignored widening script-policy environment (npm_config_ignore_scripts)") {
		t.Errorf("not said: %s", r.last)
	}
}

// Each installation of a version manager has a global configuration of its
// own. The one that runs the command in the project answers.
func TestTheProjectsNpmAnswersForTheScriptPolicy(t *testing.T) {
	for _, policy := range []string{"project", "default"} {
		m := newMachine(t)
		m.program("installs/project/bin/npm", strings.Replace(npm, "root=${0%/*/*}", "root=${0%/bin/*}", 1))
		m.program("installs/default/bin/npm", strings.Replace(npm, "root=${0%/*/*}", "root=${0%/bin/*}", 1))
		m.file("installs/"+policy+"/npmrc", "ignore-scripts=true\n")
		os.Remove(m.root + "/node/npm")
		m.program("shims/npm", "#!/bin/sh\n# safe-gate-wrapper v1 tool=mise\n")
		m.program("shims/mise", `#!/bin/bash
root=`+m.root+`; use=default; [[ $PWD != $root/project* ]] || use=project
[[ $1 != which ]] || { echo "$root/installs/$use/bin/npm"; exit; }
exec "$root/installs/$use/bin/npm" "$@"
`)
		m.env[0] = "PATH=" + m.root + "/shims:/usr/bin:/bin"
		if r := m.run("rebuild"); r.code != 0 || strings.Contains(r.out, held) != (policy == "project") {
			t.Errorf("policy of the %s installation: %+v", policy, r)
		}
	}
}

func TestAVariableDecidesOnlyTheSettingItIsIn(t *testing.T) {
	file := t.TempDir() + "/npmrc"
	for text, want := range map[string]string{
		"//r.example/:_authToken=${TOKEN}":     "",
		"registry=${REG}\n@s:registry = ${R?}": "",
		"; ignore-scripts=${X}":                "",
		"prefix=${HOME}/.npm":                  "",
		`cafile=C:\\x`:                         "",
		"email=\\u0024{X}":                     "",
		"ignore-scripts=${X}":                  "env",
		" ignore-scripts = ${X}":               "env",
		"fund=1\rignore-scripts=${X}":          "env",
		"userconfig=${X}":                      "env",
		"prefix=${X}":                          "env",
		"${X}=false":                           "env",
		`"ignore-scripts"=${X}`:                "env",
		"ignore-scripts[]=${X}":                "env",
		`"\u0024{X}"=false`:                    "escape",
		`ignore-scripts="\u0024{X}"`:           "escape",
	} {
		os.WriteFile(file, []byte(text), 0o600)
		decided, escape := decidedByEnv(file)
		got := map[bool]string{true: "env"}[decided]
		if escape {
			got = "escape"
		}
		if got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
	m := newMachine(t)
	m.file("home/.npmrc", "//r.example/:_authToken=${TOKEN}\n")
	if r := m.run("rebuild"); strings.Contains(r.out, held) || r.last != "" {
		t.Errorf("a credential from the environment holds the scripts: %+v", r)
	}
	m.file("home/.npmrc", "ignore-scripts=${X}\n")
	if r := m.run("rebuild"); !strings.Contains(r.out, held) || !strings.Contains(r.last, "from the environment") {
		t.Errorf("a policy from the environment is trusted: %+v", r)
	}
}

func TestAListingThatIsNotOfThisCallAnswersNothing(t *testing.T) {
	const cli = "; \"cli\" config from command line options\n\ncache = \"/c\"\n"
	for listing, want := range map[string]string{
		cli: "ok", "; \"user\" config from /u\n" + cli: "ok /u", "; \"global\" config from /g\n; \"builtin\" config from /b\n" + cli: "ok /g /b",
		"": "", "; \"cli\" config from command line options\ncache = \"/other\"\n": "", "cache = \"/c\"\n": "",
		"; \"project\" config from /p\n" + cli: "", "; \"new\" config from /p\n" + cli: "",
		"userconfig = \"/x\"\n" + cli: "", "; userconfig = \"/x\" ; overridden\n" + cli: "",
	} {
		files, ok := listedFiles(listing, "/c")
		got := strings.Join(append(map[bool][]string{true: {"ok"}}[ok], files...), " ")
		if got != want {
			t.Errorf("%q: %q, want %q", listing, got, want)
		}
	}
}

func TestScriptOptionsAndApprovalsNeedTheOperator(t *testing.T) {
	m := newMachine(t)
	for _, args := range []string{"rebuild --ignore-scripts=false kept", "uninstall --allow-scripts=x kept"} {
		m.expect(args, 102, "", "is a script-policy option that requires confirmation")
	}
	for _, args := range []string{"approve-scripts kept", "deny-scripts kept", "install-scripts approve kept", "install-scripts prune", "approve-scripts --all --allow-scripts-pending"} {
		m.expect(args, 102, "", "writes package.json#allowScripts")
	}
	for _, args := range []string{"install-scripts", "install-scripts ls", "install-scripts prune --dry-run", "approve-scripts --allow-scripts-pending"} {
		m.expect(args, 0, "", "")
	}
	code, screen := m.typed("y\n", "rebuild --ignore-scripts=false kept")
	if code != 0 || !strings.Contains(screen, "(--ignore-scripts) — dependency install scripts may run (targets: kept)") ||
		!strings.Contains(screen, "allowScripts: kept=true") || !strings.Contains(m.taken("data/run/audit.log"), "SCRIPT_HOLD_CONFIRMED") {
		t.Errorf("accepted: %d %s", code, screen)
	}
	if code, screen = m.typed("n\n", "approve-scripts kept"); code != 100 || !strings.Contains(screen, "operator declined script-approval change") {
		t.Errorf("declined: %d %s", code, screen)
	}
	if code, screen = m.typed("\x04", "approve-scripts kept"); code != 102 || !strings.Contains(screen, "could not read operator terminal") {
		t.Errorf("unanswered: %d %s", code, screen)
	}
}

func TestAGlobalInstallRunsTheScriptsTheOperatorReviewed(t *testing.T) {
	m := newMachine(t)
	m.file("config/run/scripts-allow.json", `{"packages":{"a":{"version":"1.0.0"},"dep":{"version":"2.0.0"},"py":{"version":"1","ecosystem":"python"}}}`)
	r := m.run("install -g a@1.0.0")
	if r.out != "npm install -g a@1.0.0\nnpm_config_allow_scripts=a@1.0.0,dep@2.0.0\nnpm_config_ignore_scripts=false\nnpm_config_strict_allow_scripts=true\n" {
		t.Errorf("not allowed: %s %s", r.out, r.last)
	}
	if r = m.run("install -g a@1.0.1"); r.out != "npm install -g a@1.0.1\n" || !strings.Contains(r.last, "is pinned to a@1.0.0") {
		t.Errorf("another version: %+v", r)
	}
	m.file("npm-version", "11.20.0\n")
	if r = m.run("install -g a@1.0.0"); r.out != "npm install -g a@1.0.0\n" || !strings.Contains(r.last, "npm 11.20.0 has no per-command allow-scripts") {
		t.Errorf("an older npm: %+v", r)
	}
	m.file("npm-version", "12.2.3\n")
	m.program("bin/safe-audit", strings.Replace(auditor, "echo implicit-default", "echo https://r.example", 1))
	if r = m.run("install -g a@1.0.0"); r.out != "npm install -g a@1.0.0\n" || !strings.Contains(r.last, "the effective source here differs") {
		t.Errorf("another registry: %+v", r)
	}
}

// Lines of ordinary work. Reading npm's options closely must cost them
// nothing.
func TestEverydayCommandsGoThrough(t *testing.T) {
	m := newMachine(t)
	m.file("project/dir/package.json", "{}")
	for audited, lines := range map[string]string{
		"scan ok": `install ok
install -D ok
i --save-dev ok
add --save-exact ok
install --legacy-peer-deps ok
install --no-audit --no-fund ok
install --prefer-offline ok
install --omit=dev ok
install --omit dev ok
install --include=dev ok
install --include dev ok
install --registry=https://registry.npmjs.org/ ok
--loglevel=error install ok
install --loglevel=error ok
install --loglevel error ok
install ok --loglevel=error
install --prefix=dir ok
install --cache=dir ok
install --tag=next ok
install --tag next ok
install --before=2026-01-01 ok
install --before 2026-01-01 ok
install --install-strategy=nested ok
install --cpu=x64 ok
install --os=linux ok
install --save-exact=true ok
install -S ok
install --color=always ok
--color=always install ok
install --min-release-age=7 ok
update ok`,
		"scan": `install
ci
ci --omit=dev
update`,
		// npm reads -gD as --global --save-dev.
		"ok": `install -g ok
install -gD ok
exec --yes ok
x ok
exec --package=ok -- ok hi
exec --yes --package=ok -- ok`,
		"": `exec -c ok
run build --silent
run test -- --watch=false
run build --mode=production
run build --if-present
view ok --json
view ok version
publish --access=public
version patch --message=chore:%s
--help
ls --depth=0
outdated --json
audit --audit-level=high
config set fund=false
uninstall ok`,
	} {
		for _, args := range strings.Split(lines, "\n") {
			m.expect(args, 0, audited, "")
		}
	}
	// An older npm takes the word after these as a package.
	for _, args := range []string{"install --install-strategy nested ok", "install --cpu x64 ok", "install --os linux ok"} {
		m.expect(args, 100, "", "write the value attached")
	}
}
