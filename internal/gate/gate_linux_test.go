//go:build linux

package gate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// The test binary plays the gate at a terminal of its own when this is set.
const childVariable = "SAFE_GATE_TEST_ROOT"

func TestMain(m *testing.M) {
	if root := os.Getenv(childVariable); root != "" {
		environ := os.Environ()
		kept := environ[:0]
		for _, entry := range environ {
			if !strings.HasPrefix(entry, childVariable+"=") {
				kept = append(kept, entry)
			}
		}
		g := newGate(root, kept...)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = os.Stdin, os.Stdout, os.Stderr
		if os.Args[1] == "scan" {
			g.Tool = os.Args[2]
			os.Exit(g.ScanProject())
		}
		os.Exit(g.CheckMany(os.Args[1], os.Args[2:]...))
	}
	os.Exit(m.Run())
}

func newGate(root string, environ ...string) *Gate {
	g := New(&host.Host{
		Name: "safe", Dir: root + "/bin", Caller: callerenv.Capture(environ),
		Roots: roots.Roots{Home: root, Config: root + "/config", Data: root + "/data", Bin: root + "/bin", Cache: root + "/cache", Source: "record"},
	})
	g.latestSkip = true
	return g
}

// machine is an installation whose auditor answers with the status and the
// document the test wrote. The auditor keeps the arguments of each call.
type machine struct {
	*testing.T
	root string
}

const auditor = `#!/bin/sh
root=${0%/bin/*}
printf '%s\n' "$*" >>"$root/calls"
out=
for a; do [ "$last" = --result-out ] && out=$a; last=$a; done
case " $* " in
*" effective-sources "*) echo implicit-default; exit 0 ;;
*" record-installed "*) exit 0 ;;
esac
n=$(($(cat "$root/turn" 2>/dev/null || echo 0) + 1)); echo "$n" >"$root/turn"
[ -z "$out" ] || [ ! -e "$root/document" ] || cat "$root/document" >"$out"
[ ! -e "$root/hang" ] || { trap '' TERM; sleep 60 & echo $! >"$root/hang"; wait; sleep 60; }
exit "$(sed -n "${n}p" "$root/status")"
`

func newMachine(t *testing.T) *machine {
	m := &machine{t, t.TempDir()}
	m.program("bin/safe-audit", auditor)
	return m
}

func (m *machine) file(name, content string) string {
	m.Helper()
	path := filepath.Join(m.root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		m.Fatal(err)
	}
	return path
}

func (m *machine) program(name, content string) string {
	// A test that forks while the file is open for writing would keep it
	// busy, and it could not start.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	path := m.file(name, content)
	if err := os.Chmod(path, 0o755); err != nil {
		m.Fatal(err)
	}
	return path
}

func (m *machine) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(m.root, name))
	return string(raw)
}

// decisions are the words the audit log holds.
func (m *machine) decisions() string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(m.read("data/run/audit.log")), "\n") {
		if fields := strings.Split(line, " | "); len(fields) > 5 {
			out = append(out, fields[5])
		}
	}
	return strings.Join(out, " ")
}

// check runs Check without a terminal.
func (m *machine) check(status, spec, ecosystem string, environ ...string) (code int, last string) {
	m.Helper()
	os.Remove(m.root + "/turn")
	m.file("status", status+"\n")
	stderr, err := os.Create(filepath.Join(m.root, "stderr"))
	if err != nil {
		m.Fatal(err)
	}
	defer stderr.Close()
	null, _ := os.Open(os.DevNull)
	defer null.Close()
	g := newGate(m.root, environ...)
	g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, stderr, stderr
	code = g.Check(spec, ecosystem)
	lines := strings.Split(strings.TrimSpace(m.read("stderr")), "\n")
	return code, lines[len(lines)-1]
}

// answer runs the checks at a terminal where the operator types.
func (m *machine) answer(status, typed string, args ...string) (code int, screen string) {
	m.Helper()
	os.Remove(m.root + "/turn")
	m.file("status", strings.ReplaceAll(status, " ", "\n")+"\n")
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
	exe, _ := os.Executable()
	cmd := exec.Command(exe, args...)
	cmd.Env = []string{childVariable + "=" + m.root}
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

func TestAnOutcomeEndsTheSameWayWithoutAnOperator(t *testing.T) {
	for _, c := range []struct {
		status, decision string
		code             int
		last             string
	}{
		{"0", "PROCEED", 0, ""},
		{"1", "REFUSED_WARN", 100, "safe: BLOCKED npm install of x@1.0.0 — safe audit verdict WARN; to allow: ask the operator to run: safe run host-allow add x@1.0.0 — then retry; details: safe explain"},
		{"10", "REFUSED_WARN", 100, "verdict WARN"},
		{"11", "REFUSED_INFRA_NONTTY", 102, "not a package finding"},
		{"12", "", 102, "Socket is rate-limited"},
		{"13", "REFUSED_CONSENT_NONTTY", 102, "fresh release inside the Socket window"},
		{"14", "REFUSED_PENDING_NONTTY", 102, "still pending"},
		{"15", "REFUSED_TOLERATED_NONTTY", 102, "not an all-green check"},
		{"16", "ALLOWED_VIA_FOLLOWED_GRANT", 0, ""},
		{"17", "REFUSED_RECORDED_BLOCK_OVERRIDE_NONTTY", 102, "covered by an operator override"},
		{"18", "REFUSED_AUDIT_INFRA", 100, "carried no evidence"},
		{"19", "REFUSED_PRIVATE_NONTTY", 102, "private registry trust needs an operator decision"},
		{"2", "REFUSED_BLOCK", 104, "safe audit verdict BLOCK"},
		{"20", "REFUSED_BLOCK", 104, "safe audit verdict BLOCK"},
		{"21", "ALLOWED_VIA_FOLLOWED_INSTALL", 0, ""},
		{"22", "ALLOWED_VIA_LOCAL_APPROVAL", 0, ""},
		{"30", "REFUSED_AUDIT_INFRA", 100, "could not run (audit-infrastructure breakage, not a package finding); rerun install.sh"},
		{"124", "TIMEOUT_FAILCLOSED", 100, "timed out (fail closed)"},
		{"7", "REFUSED_AUDIT_ERROR", 100, "failed with exit 7"},
	} {
		m := newMachine(t)
		code, last := m.check(c.status, "x@1.0.0", "npm")
		if code != c.code || !strings.Contains(last, c.last) || m.decisions() != c.decision {
			t.Errorf("status %s: %d %q %q", c.status, code, last, m.decisions())
		}
		if code != 0 && !strings.HasSuffix(last, "details: safe explain") {
			t.Errorf("status %s: last line %q", c.status, last)
		}
	}
}

func TestAnAgentIsNotAskedAtATerminal(t *testing.T) {
	m := newMachine(t)
	if code, last := m.check("10", "x@1.0.0", "npm", "CLAUDECODE=1"); code != 100 || !strings.Contains(last, "verdict WARN") {
		t.Errorf("%d %q", code, last)
	}
}

const oneVersion = `{"package":"x","resolved_versions":["1.0.0"],"source_identity":"implicit-default","block":{"class":%q,"advisories":["GHSA-1"]}}`

func TestUnreadableRegistryRepairHint(t *testing.T) {
	for _, tc := range []struct {
		source string
		repair bool
	}{
		{"explicit:unreadable:.yarnrc", true},
		{"explicit:https://registry.npmjs.org unreadable:.npmrc", true},
		{"explicit:https://corp.example/unreadable:.npmrc", false},
		{"implicit-default", false},
	} {
		m := newMachine(t)
		m.file("document", strings.Replace(fmt.Sprintf(oneVersion, ""), "implicit-default", tc.source, 1))
		code, last := m.check("10", "x@1.0.0", "npm")
		if code != 100 || m.decisions() != "REFUSED_WARN" ||
			strings.Contains(last, "repair the registry configuration") != tc.repair ||
			strings.Contains(last, "host-allow add") == tc.repair {
			t.Errorf("%s: %d %q", tc.source, code, last)
		}
	}
}

func TestTheOperatorAnswers(t *testing.T) {
	for _, c := range []struct {
		name, status, class, typed string
		code                       int
		decision, record           string
	}{
		{"a finding, once", "10", "", "y\n", 0, "WARN_TTY_OVERRIDE", "WARN_TTY_OVERRIDE"},
		{"a finding, declined", "10", "", "\n", 100, "REFUSED_WARN_DECLINED", ""},
		{"an outage", "11", "", "yes\n", 0, "INFRA_TTY_OVERRIDE", "INFRA_TTY_OVERRIDE"},
		{"an outage, declined", "11", "", "n\n", 100, "REFUSED_INFRA_DECLINED", ""},
		{"a rate limit", "12", "", "y\n", 0, "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE", "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE"},
		{"a rate limit, declined", "12", "", "n\n", 100, "", ""},
		{"enter runs the Socket check", "13 0", "", "\n", 0, "SOCKET_CONSENT_GRANTED PROCEED", "GO_SOCKET_CONFIRMED"},
		{"the Socket check finds something", "13 20", "", "y\nno\n", 100, "SOCKET_CONSENT_GRANTED REFUSED_BLOCK_DECLINED", ""},
		{"the Socket check asks again", "13 13", "", "y\ny\n", 100, "SOCKET_CONSENT_GRANTED REFUSED_CONSENT_CHANNEL", ""},
		{"without the Socket check", "13", "", "n\n", 0, "SOCKET_CONSENT_DECLINED", "GO_SOCKET_DECLINED"},
		{"a pending score", "14", "", "y\n", 0, "PENDING_SOCKET_TTY_OVERRIDE", "GO_PENDING_CONFIRMED"},
		{"a tolerated finding", "15", "", "y\n", 0, "TOLERATED_WARN_TTY_OVERRIDE", "TOLERATED_WARN_TTY_OVERRIDE"},
		{"a recorded override", "17", "advisory", "y\n", 0, "RECORDED_BLOCK_OVERRIDE_TTY", "RECORDED_BLOCK_OVERRIDE_TTY"},
		{"a private package", "19", "", "y\n", 0, "PRIVATE_TTY_OVERRIDE", ""},
		{"a blocked version, typed", "20", "advisory", "x@1.0.0\n", 0, "BLOCK_TTY_OVERRIDE", "BLOCK_TTY_OVERRIDE"},
		{"a blocked version, yes is not its name", "20", "advisory", "y\n", 100, "REFUSED_BLOCK_DECLINED", ""},
		{"malware is not recorded", "20", "malware", "x@1.0.0\n", 0, "BLOCK_TTY_OVERRIDE", ""},
		{"malware takes no record", "20", "malware", "record x@1.0.0\n", 100, "REFUSED_BLOCK_DECLINED", ""},
		{"no audit at all", "30", "", "y\n", 0, "NO_AUDIT_TTY_OVERRIDE", ""},
		{"no audit at all, declined", "124", "", "n\n", 100, "TIMEOUT_FAILCLOSED", ""},
	} {
		m := newMachine(t)
		class := c.class
		if class == "" {
			class = "advisory"
		}
		m.file("document", fmt.Sprintf(oneVersion, class))
		code, screen := m.answer(c.status, c.typed, "npm", "x@1.0.0")
		if code != c.code || m.decisions() != c.decision {
			t.Errorf("%s: %d %q\n%s", c.name, code, m.decisions(), screen)
		}
		if c.status == "11" && !strings.Contains(screen, "infrastructure breakage, NOT a package finding") {
			t.Errorf("%s: the question does not say what is missing\n%s", c.name, screen)
		}
		_, recorded, _ := strings.Cut(m.read("calls"), "--verdict ")
		recorded, _, _ = strings.Cut(recorded, " ")
		if recorded != c.record {
			t.Errorf("%s: recorded %q", c.name, recorded)
		}
	}
}

func TestAClosedTerminalAnswersNothing(t *testing.T) {
	for _, status := range []string{"10", "11", "12", "13", "14", "15", "17", "19", "20", "30"} {
		m := newMachine(t)
		m.file("document", fmt.Sprintf(oneVersion, "advisory"))
		// End of input.
		code, screen := m.answer(status, "\x04", "npm", "x@1.0.0")
		if code != 102 || !strings.Contains(screen, "could not confirm the operator's answer") || m.decisions() != "REFUSED_CONFIRMATION_UNAVAILABLE" {
			t.Errorf("status %s: %d %q\n%s", status, code, m.decisions(), screen)
		}
	}
}

func TestARateLimitIsAcceptedOncePerCommand(t *testing.T) {
	m := newMachine(t)
	code, screen := m.answer("12 12", "y\n", "npm", "x@1.0.0", "y@1.0.0")
	if code != 0 || strings.Count(screen, "continue this install without Socket scores?") != 1 {
		t.Errorf("%d\n%s", code, screen)
	}
	if code, _ = m.answer("12 10", "y\nn\n", "npm", "x@1.0.0", "y@1.0.0"); code != 100 {
		t.Errorf("a finding about the second package passed: %d", code)
	}
}

func TestAGrantIsOfferedOnlyWhereItCanBeHeld(t *testing.T) {
	m := newMachine(t)
	m.program("bin/safe-run", "#!/bin/sh\necho \"$*\" >>\"${0%/bin/*}/grants\"\n")
	if code, _ := m.answer("10", "a\n", "python", "x@1.0.0"); code != 0 || m.read("grants") != "host-allow add x@1.0.0 --ecosystem python\n" {
		t.Errorf("%d %q", code, m.read("grants"))
	}
	code, screen := m.answer("10", "a\n", "cargo", "x@1.0.0")
	if code != 100 || strings.Contains(screen, "[a]") || strings.Count(m.read("grants"), "\n") != 1 {
		t.Errorf("%d %q\n%s", code, m.read("grants"), screen)
	}
	m.file("document", fmt.Sprintf(oneVersion, "advisory"))
	if code, _ := m.answer("20", "record x@1.0.0\n", "npm", "x@1.0.0"); code != 0 || !strings.HasSuffix(m.read("grants"), "host-allow add x@1.0.0 --accept-block\n") {
		t.Errorf("%d %q", code, m.read("grants"))
	}
}

func TestAnExactGrantCoversAFindingAndNotABlock(t *testing.T) {
	m := newMachine(t)
	m.file("config/run/host-allow.json", `{"packages":{"x":{"version":"1.0.0"},"p":{"version":"1.0.0","ecosystem":"pipx"},"c":{"version":"1.0.0","ecosystem":"cargo"}}}`)
	for _, c := range []struct {
		status, spec, ecosystem string
		code                    int
	}{
		{"10", "x@1.0.0", "npm", 0}, {"11", "x@1.0.0", "npm", 0}, {"12", "x@1.0.0", "npm", 0}, {"20", "x@1.0.0", "npm", 104},
		{"10", "x@1.0.1", "npm", 100}, {"10", "x", "npm", 100}, {"10", "x@1.0.0", "python", 100},
		{"10", "p@1.0.0", "python", 0}, {"10", "c@1.0.0", "cargo", 100},
	} {
		if code, last := m.check(c.status, c.spec, c.ecosystem); code != c.code {
			t.Errorf("%+v: %d %s", c, code, last)
		}
	}
	m.file("config/run/host-allow.json", `{"packages":{"x":{"version":"1.0.0"}},"packages":{"x":{"version":"1.0.0"}}}`)
	if code, _ := m.check("10", "x@1.0.0", "npm"); code != 100 {
		t.Error("a store that names a member twice granted a package")
	}
}

func TestATimeoutStandsOnARecentCleanAuditOfTheSameSource(t *testing.T) {
	receipt := func(version, verdict, source string, age time.Duration) string {
		return fmt.Sprintf(`{"packages":{"rust:x":{"version":%q,"verdict":%q,"source":%q,"first_allowed":%q}}}`,
			version, verdict, source, time.Now().Add(-age).Format(time.RFC3339))
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		name, store, config string
		code                int
	}{
		{"clean", receipt("1.0.0", "GO", "implicit-default", day), `{}`, 0},
		{"another version", receipt("1.0.1", "GO", "implicit-default", day), `{}`, 100},
		{"tolerated", receipt("1.0.0", "TOLERATED", "implicit-default", day), `{}`, 100},
		{"another source", receipt("1.0.0", "GO", "explicit:https://r.example", day), `{}`, 100},
		{"too old", receipt("1.0.0", "GO", "implicit-default", 31*day), `{}`, 100},
		{"too old for the setting", receipt("1.0.0", "GO", "implicit-default", 3*day), `{"install":{"auto_allow_ttl_days":2}}`, 100},
	} {
		m := newMachine(t)
		m.file("config/run/install-known.json", c.store)
		m.file("config/run/config.json", c.config)
		if code, last := m.check("124", "x@1.0.0", "cargo"); code != c.code {
			t.Errorf("%s: %d %s", c.name, code, last)
		}
	}
}

func TestTheAuditorGetsTheSumOfItsOwnLimits(t *testing.T) {
	for _, c := range []struct {
		config         string
		install, score int
		packages, want int
	}{
		{`{}`, 0, 0, 1, 730},
		{`{}`, 0, 0, 2, 940},
		{`{}`, 0, 25, 1, 750},
		{`{}`, 900, 0, 1, 900},
		{`{}`, 800, 0, 2, 940},
		{`{"install":{"socket":{"fresh_scan_budget_seconds":45}}}`, 0, 0, 1, 640},
		{`{"install":{"socket":{"fresh_scan_budget_seconds":0}}}`, 0, 0, 1, 730},
	} {
		m := newMachine(t)
		m.file("config/run/config.json", c.config)
		g := newGate(m.root)
		if c.install > 0 {
			g.Host.Lengthen("--timeout", "SAFE_INSTALL_TIMEOUT_SECONDS", c.install)
		}
		if c.score > 0 {
			g.Host.Lengthen("--socket-timeout", "SAFE_AUDIT_SOCKET_TIMEOUT", c.score)
		}
		if got := g.Leash(c.packages); got != time.Duration(c.want)*time.Second {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

func TestARefusalNamesTheSettingThatStopsEveryAudit(t *testing.T) {
	for config, named := range map[string]bool{
		`{"install":{"cooldown_days":36501}}`:         true,
		`{"install":{"cooldown_days":"99999999999"}}`: true,
		`{"install":{"cooldown_days":3}}`:             false,
		`{"install":{"cooldown_days":"soon"}}`:        false,
		`{}`:                                          false,
	} {
		m := newMachine(t)
		m.file("config/run/config.json", config)
		if _, last := m.check("30", "x@1.0.0", "npm"); strings.Contains(last, "install.cooldown_days") != named || strings.Contains(last, "install.sh") == named {
			t.Errorf("%s: %s", config, last)
		}
	}
}

func TestAMissingAuditorIsAChoiceOrAFault(t *testing.T) {
	for record, code := range map[string]int{
		"schema=1\ncomponents=gate,run\n":   0,
		"schema=1\ncomponents=gate,audit\n": 102,
		"schema=2\ncomponents=gate\n":       102,
		"":                                  102,
	} {
		m := newMachine(t)
		os.Remove(m.root + "/bin/safe-audit")
		if record != "" {
			m.file("bin/safe-components", record)
		}
		if got, last := m.check("0", "x@1.0.0", "npm"); got != code {
			t.Errorf("%q: %d %s", record, got, last)
		}
	}
}

func TestTheAuditorIsAskedWithTheWordsOfTheCommand(t *testing.T) {
	m := newMachine(t)
	null, _ := os.Open(os.DevNull)
	g := newGate(m.root)
	g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, null
	g.Update = true
	g.Selectors = ReadSelectors("npm", []string{"--registry", "https://a.example/", "--@s:registry=https://b.example", "--registry=https://c.example", "--registry", "https://a.example", "--tag", "next", "--userconfig=u", "-C", "sub"})
	m.file("status", "0\n")
	g.Audit(AuditRequest{Package: "x", Ecosystem: "npm", Lockfile: "l", SocketConsent: true}).Close()
	call := m.read("calls")
	before, after, _ := strings.Cut(call, "--result-out ")
	_, after, _ = strings.Cut(after, " ")
	if got := before + after; got != "--artifact-lockfile l --socket-consent --socket-budget 15 --fresh-budget 90 package-audit x --ecosystem npm --gate install --op update"+
		" --dist-tag next --registry @s:registry=https://b.example https://c.example https://a.example --project-dir sub --npm-userconfig u\n" {
		t.Error(got)
	}
}

func TestAStepGetsTheNodeOptionsThatLoadNothing(t *testing.T) {
	env := StepEnv(callerenv.Capture([]string{"NODE_OPTIONS=--require ./evil.js --max-old-space-size=4096", "NPM_CONFIG_node-options=--import x", "npm_config_registry=r"}))
	if env.Get("NODE_OPTIONS") != "--max-old-space-size=4096" || env.Get("NPM_CONFIG_node-options") != "" || env.Get("npm_config_registry") != "r" {
		t.Errorf("%q", env.Names())
	}
	if _, set := StepEnv(callerenv.Capture([]string{"NODE_OPTIONS=--inspect"})).Lookup("NODE_OPTIONS"); set {
		t.Error("an empty NODE_OPTIONS is still a value")
	}
}

func TestAnAuditThatHangsEndsWithWhatItStarted(t *testing.T) {
	m := newMachine(t)
	m.file("hang", "")
	m.file("status", "0\n")
	null, _ := os.Open(os.DevNull)
	g := newGate(m.root)
	g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, null
	cmd := g.Auditor(context.Background(), "package-audit", "x")
	if code := Bounded(cmd, 300*time.Millisecond); code != TimedOut {
		t.Fatal(code)
	}
	child, _ := strconv.Atoi(strings.TrimSpace(m.read("hang")))
	if child == 0 {
		t.Fatal("the auditor started nothing")
	}
	for i := 0; syscall.Kill(child, 0) == nil; i++ {
		if i == 50 {
			t.Fatal("what the auditor started still runs")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTheProjectScanGatesTheEcosystemOfTheTool(t *testing.T) {
	const both = `{"audit_totals":{"critical":3,"by_ecosystem":{"npm":{"critical":1},"composer":{"critical":2}}},"tool_status":{},"ecosystem_audits":{}}`
	for _, c := range []struct {
		tool, status, document string
		code                   int
		last                   string
	}{
		{"npm", "0", both, 102, "critical findings"},
		{"cargo", "0", both, 0, ""},
		{"npm", "0", "", 100, "produced no readable result"},
		{"npm", "0", both[:60], 100, "produced no readable result"},
		{"npm", "3", "", 100, "failed with exit 3"},
	} {
		m := newMachine(t)
		m.file("status", c.status+"\n")
		if c.document != "" {
			m.file("document", c.document)
		}
		stderr, _ := os.Create(filepath.Join(m.root, "stderr"))
		null, _ := os.Open(os.DevNull)
		g := newGate(m.root)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, stderr
		g.Tool = c.tool
		if code := g.ScanProject("extra.txt"); code != c.code || !strings.Contains(m.read("stderr"), c.last) {
			t.Errorf("%+v: %d %q", c, code, m.read("stderr"))
		}
		if !strings.HasPrefix(m.read("calls"), "repo-audit . --deps-only --allow-missing-tools --pip-requirement extra.txt --result-out ") {
			t.Error(m.read("calls"))
		}
	}
}

func TestACommandThatFetchesAndRunsAuditsWhatItFetches(t *testing.T) {
	npm := ExecGate{Label: "npm exec", Ecosystem: "npm", LocalBin: true, AfterCommand: true,
		From: words("--package"), Value: words("-c --cache"), Switch: words("--yes -p --silent")}
	uv := ExecGate{Label: "uv tool run", Ecosystem: "python", From: words("--from"), Extra: words("--with -w"), Refuse: words("--with-requirements")}
	for _, c := range []struct {
		gate    ExecGate
		line    string
		code    int
		audited string
	}{
		{npm, "tool@1.0.0", 0, "tool@1.0.0"},
		{npm, "--yes false tool@1.0.0 --flag x", 0, "tool@1.0.0"},
		{npm, "--silent true x", 0, "true"},
		{npm, "--package a@1 tool --package b@1", 0, "a@1 b@1"},
		{npm, "tool --package=a@1 -- --package b@1", 0, "a@1"},
		{npm, "-- tool@1.0.0 --package b", 0, "tool@1.0.0"},
		{npm, "local", 0, ""},
		{npm, "local@1.0.0", 0, "local@1.0.0"},
		{npm, "--package -- x", 100, ""},
		{npm, "--surprise tool", 100, ""},
		{npm, "--cache dir", 0, ""},
		{uv, "--with a --from b==1 tool", 0, "a b@1"},
		{uv, "tool --with a", 0, "tool"},
		{uv, "--with-requirements r tool", 100, ""},
		{uv, "--with-requirements=r tool", 100, ""},
	} {
		m := newMachine(t)
		m.program("node_modules/.bin/local", "")
		m.file("status", strings.Repeat("0\n", 5))
		null, _ := os.Open(os.DevNull)
		g := newGate(m.root).In(m.root, nil)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, null
		code := g.ExecGate(c.gate, strings.Fields(c.line))
		var audited []string
		for _, call := range strings.Split(m.read("calls"), "\n") {
			if _, rest, ok := strings.Cut(call, "package-audit "); ok {
				spec, _, _ := strings.Cut(rest, " ")
				audited = append(audited, spec)
			}
		}
		if code != c.code || strings.Join(audited, " ") != c.audited {
			t.Errorf("%s %s: %d %q", c.gate.Label, c.line, code, audited)
		}
	}
}

func TestAPrivateProjectIsAskedAboutOnlyWithAPrivateRegistry(t *testing.T) {
	m := newMachine(t)
	m.file("package.json", "{}")
	run := func(status, document string) (int, string) {
		os.Remove(m.root + "/turn")
		m.file("status", status+"\n")
		m.file("document", document)
		stderr, _ := os.Create(m.root + "/stderr")
		defer stderr.Close()
		null, _ := os.Open(os.DevNull)
		g := newGate(m.root).In(m.root, nil)
		g.Host.Stdin, g.Host.Stdout, g.Host.Stderr = null, null, stderr
		g.Subcommand = "install"
		return g.PrivateNpm("pnpm", "install", []string{"install"}), m.read("stderr")
	}
	if code, _ := run("20", ""); code != 0 || m.read("calls") != "" {
		t.Errorf("%d %q", code, m.read("calls"))
	}
	m.file("config/run/private-registries.json", "{}")
	lines := `{"package":"@p/x","resolved_versions":["1.0.0"],"block":{"class":"private"},"private_registry_lines":[{"package":"@p/x@1.0.0","extra":"registry=r"}]}`
	for _, c := range []struct {
		status, document string
		code             int
		said             string
	}{
		{"0", "", 0, ""}, {"18", lines, 0, ""}, {"18", "{}", 100, "carried no audit line"},
		{"19", lines, 102, "pnpm install of @p/x@1.0.0"}, {"20", lines, 104, "pnpm install of @p/x@1.0.0"}, {"7", "", 100, "could not run"},
	} {
		if code, said := run(c.status, c.document); code != c.code || !strings.Contains(said, c.said) {
			t.Errorf("%s: %d %s", c.status, code, said)
		}
	}
	if !strings.HasSuffix(strings.SplitN(m.read("calls"), "\n", 2)[0], "private-npm-project --gate install --tool pnpm --class install --project-dir . -- install") {
		t.Error(m.read("calls"))
	}
}

func TestTheOperatorDecidesOnAProjectScan(t *testing.T) {
	const critical = `{"audit_totals":{"critical":1},"tool_status":{},"ecosystem_audits":{}}`
	for _, c := range []struct {
		name, status, document, typed string
		code                          int
		said                          string
	}{
		{"critical findings, accepted", "0", critical, "y\n", 0, "proceed despite the critical findings"},
		{"critical findings, declined", "0", critical, "\n", 100, "you declined to proceed"},
		{"critical findings, no answer", "0", critical, "\x04", 102, "could not confirm the operator's answer"},
		{"a scan that failed", "3", "", "", 0, "the project was NOT audit-gated"},
		{"a scan without a result", "0", "", "", 0, "the project was NOT audit-gated"},
	} {
		m := newMachine(t)
		if c.document != "" {
			m.file("document", c.document)
		}
		code, screen := m.answer(c.status, c.typed, "scan", "npm")
		if code != c.code || !strings.Contains(screen, c.said) {
			t.Errorf("%s: %d\n%s", c.name, code, screen)
		}
		if c.typed == "" && strings.Contains(screen, "[y/N]") {
			t.Errorf("%s: a question with nothing to decide\n%s", c.name, screen)
		}
	}
}

// Only one exact version of a class the auditor named can be typed: anything
// else leaves nothing to accept.
func TestABlockWithoutOneExactVersionIsNotOverridden(t *testing.T) {
	for name, document := range map[string]string{
		"no document":        "",
		"cut short":          `{"package":"x","resolved_vers`,
		"two versions":       `{"package":"x","resolved_versions":["1.0.0","1.0.1"],"block":{"class":"advisory"}}`,
		"no version":         `{"package":"x","resolved_versions":[],"block":{"class":"advisory"}}`,
		"an unnamed class":   `{"package":"x","resolved_versions":["1.0.0"],"block":{}}`,
		"a class of its own": `{"package":"x","resolved_versions":["1.0.0"],"block":{"class":"unresolved"}}`,
	} {
		m := newMachine(t)
		if document != "" {
			m.file("document", document)
		}
		code, screen := m.answer("20", "x@1.0.0\n", "npm", "x@1.0.0")
		if code != 104 || strings.Contains(screen, "anything else cancels") || m.decisions() != "REFUSED_BLOCK" {
			t.Errorf("%s: %d %q\n%s", name, code, m.decisions(), screen)
		}
	}
}

func TestAProgramWithoutDescriptorsPassesNothing(t *testing.T) {
	m := newMachine(t)
	m.file("status", "10\n")
	exe, _ := os.Executable()
	for limit := 3; limit <= 16; limit++ {
		os.Remove(m.root + "/turn")
		cmd := exec.Command("/bin/sh", "-c", `ulimit -n "$1" && exec "$2" npm x@1.0.0`, "sh", strconv.Itoa(limit), exe)
		cmd.Env = []string{childVariable + "=" + m.root}
		cmd.Run()
		if cmd.ProcessState.ExitCode() == 0 {
			t.Errorf("with %d descriptors a finding passes", limit)
		}
	}
}

// What the operator accepted is installed. A grant that was not recorded is
// said, and no other program is asked to record it.
func TestAGrantThatFailsIsSaid(t *testing.T) {
	m := newMachine(t)
	m.program("elsewhere/safe-run", "#!/bin/sh\necho \"$*\" >>\""+m.root+"/planted\"\n")
	t.Setenv("PATH", m.root+"/elsewhere:/usr/bin:/bin")
	code, screen := m.answer("10", "a\n", "npm", "x@1.0.0")
	if code != 0 || !strings.Contains(screen, "not recorded") || m.read("planted") != "" {
		t.Errorf("without a runner: %d %q\n%s", code, m.read("planted"), screen)
	}
	m.program("bin/safe-run", "#!/bin/sh\nexit 1\n")
	if code, screen = m.answer("10", "a\n", "npm", "x@1.0.0"); code != 0 || !strings.Contains(screen, "not recorded") {
		t.Errorf("a runner that refuses: %d\n%s", code, screen)
	}
	left, _ := filepath.Glob(m.root + "/cache/*/*")
	if len(left) > 0 {
		t.Errorf("left behind: %q", left)
	}
}
