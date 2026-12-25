package dispatch

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

// The test binary plays "safe install" when this names an installation.
const installVariable = "SAFE_DISPATCH_TEST_ROOT"

func TestMain(m *testing.M) {
	root := os.Getenv(installVariable)
	if root == "" {
		os.Exit(m.Run())
	}
	os.Unsetenv(installVariable)
	h := &host.Host{
		Name: "safe", Dir: root + "/bin", Caller: callerenv.Capture(os.Environ()), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Roots: roots.Roots{Home: root, Config: root + "/config", Data: root + "/data", Bin: root + "/bin", Cache: root + "/cache", Source: "record"},
	}
	g := gate.New(h)
	g.Tools["npm"] = npmgate.Run
	os.Exit(Install(g, os.Args[1:]))
}

// installer is an installation with a fake auditor, runner and npm. Each writes
// its command line in calls. The auditor answers with the next status of the
// file status, and a scan with the file document.
type installer struct {
	*testing.T
	root string
}

func newInstaller(t *testing.T) *installer {
	m := &installer{t, t.TempDir()}
	program(t, m.root+"/bin/safe-audit", `root=${0%/bin/*}
echo "safe-audit $*" >>"$root/calls"
out=
for a; do [ "$last" = --result-out ] && out=$a; last=$a; done
case " $* " in
*" effective-sources "*) echo implicit-default; exit ;;
*" record-installed "*) exit ;;
*" repo-audit "*) [ ! -e "$root/document" ] || cat "$root/document" >"$out"; echo "Not scanned: /mnt/share"; echo "Details: /published"; exit "$(cat "$root/status")" ;;
esac
n=$(($(cat "$root/turn" 2>/dev/null || echo 0) + 1)); echo "$n" >"$root/turn"
status=$(sed -n "${n}p" "$root/status")
[ "$status" != 18 ] || echo '{"private_registry":{"audit_extra":"registry=r"}}' >"$out"
exit "$status"`)
	program(t, m.root+"/bin/safe-run", `echo "safe-run $*" >>"${0%/bin/*}/calls"`)
	program(t, m.root+"/tools/npm", `[ "$1" = config ] || [ "$1" = --version ] || echo "npm $*" >>"${0%/tools/*}/calls"
exit "$(cat "${0%/tools/*}/npm-status" 2>/dev/null || echo 0)"`)
	m.write("config/run/config.json", `{"install":{"project_lane":false}}`)
	if err := os.Mkdir(m.root+"/project", 0o755); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *installer) write(name, text string) {
	m.Helper()
	path := m.root + "/" + name
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		m.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		m.Fatal(err)
	}
}

func (m *installer) read(name string) string {
	raw, _ := os.ReadFile(m.root + "/" + name)
	return string(raw)
}

// calls are the commands that were started, without the questions the gate asks
// its auditor and npm on the side.
func (m *installer) calls() (list []string) {
	for line := range strings.Lines(m.read("calls")) {
		line = strings.TrimSuffix(line, "\n")
		if i := strings.Index(line, " package-audit "); i >= 0 {
			line = "audit " + strings.Fields(line[i:])[1]
		}
		if !strings.Contains(line, "record-installed") && !strings.Contains(line, "effective-sources") {
			list = append(list, line)
		}
	}
	return list
}

func (m *installer) decisions() (list []string) {
	for line := range strings.Lines(m.read("data/run/audit.log")) {
		if fields := strings.Split(strings.TrimSpace(line), " | "); len(fields) > 5 {
			list = append(list, fields[5])
		}
	}
	return list
}

func (m *installer) command(statuses string, args []string) *exec.Cmd {
	for _, name := range []string{"turn", "calls", "data/run/audit.log"} {
		os.Remove(m.root + "/" + name)
	}
	m.write("status", strings.ReplaceAll(statuses, " ", "\n")+"\n")
	exe, err := os.Executable()
	if err != nil {
		m.Fatal(err)
	}
	cmd := exec.Command(exe, args...)
	cmd.Dir = m.root + "/project"
	cmd.Env = []string{installVariable + "=" + m.root, "PATH=" + m.root + "/tools:/usr/bin:/bin", "HOME=" + m.root}
	return cmd
}

// run is an install nobody watches. last is its last line on stderr.
func (m *installer) run(statuses string, args ...string) (code int, last string) {
	m.Helper()
	cmd := m.command(statuses, args)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Run()
	m.write("stdout", stdout.String())
	lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
	return cmd.ProcessState.ExitCode(), lines[len(lines)-1]
}

// answer is an install at the operator's terminal, where they type.
func (m *installer) answer(statuses, typed string, args ...string) (code int, screen string) {
	m.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	var unlock, number int32
	for request, value := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			m.Fatal(errno)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Fatal(err)
	}
	cmd := m.command(statuses, args)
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
	hung := time.AfterFunc(60*time.Second, func() { cmd.Process.Kill() })
	cmd.Wait()
	hung.Stop()
	select {
	case screen = <-seen:
	case <-time.After(10 * time.Second):
		m.Fatal("the terminal stayed open")
	}
	return cmd.ProcessState.ExitCode(), screen
}

func (m *installer) wantCalls(want ...string) {
	m.Helper()
	if got := m.calls(); !slices.Equal(got, want) {
		m.Errorf("started\n  %q\nwant\n  %q", got, want)
	}
}

func (m *installer) wantDecision(want string) {
	m.Helper()
	if !slices.Contains(m.decisions(), want) {
		m.Errorf("the log has %q, want %s", m.decisions(), want)
	}
}

func TestInstallNobodyWatches(t *testing.T) {
	m := newInstaller(t)
	for _, c := range []struct {
		statuses string
		code     int
		decision string
	}{
		{"0 0", 0, "INSTALL_UNATTENDED_GREEN"},
		{"16 0", 0, "INSTALL_UNATTENDED_FOLLOWED_GRANT"},
		{"0 21", 0, "INSTALL_UNATTENDED_FOLLOWED_INSTALL"},
		{"22 16", 0, "INSTALL_UNATTENDED_LOCAL_APPROVAL"},
		{"18 21", 0, "INSTALL_UNATTENDED_PRIVATE_REGISTRY"},
		{"14 0", 102, "REFUSED_PENDING_NONTTY"},
		{"0 15", 102, "REFUSED_TOLERATED_NONTTY"},
		{"0 11", 102, "REFUSED_INFRA_NONTTY"},
		{"16 10", 100, "REFUSED_WARN"},
		{"0 2", 104, "REFUSED_BLOCK"},
	} {
		code, last := m.run(c.statuses, "-g", "x@1.0.0", "y@1.0.0")
		if code != c.code {
			t.Errorf("%s: %d %s", c.statuses, code, last)
		}
		m.wantDecision(c.decision)
		if code == 0 {
			// The gate of npm asks nobody again.
			m.wantCalls("audit x@1.0.0", "audit y@1.0.0", "npm install -g x@1.0.0 y@1.0.0")
		} else if slices.ContainsFunc(m.calls(), func(call string) bool { return strings.HasPrefix(call, "npm") }) {
			t.Errorf("%s: npm was started: %q", c.statuses, m.calls())
		}
	}
}

// A grant of the past lets one package through. It says nothing of the others,
// and an install that is not all accepted is the operator's.
func TestAGrantDoesNotCarryTheCommand(t *testing.T) {
	m := newInstaller(t)
	m.write("config/run/host-allow.json", `{"packages":{"x":{"version":"1.0.0","ecosystem":"npm"}}}`)
	if code, last := m.run("10 0", "-g", "x@1.0.0", "y@1.0.0"); code != 102 || !strings.Contains(last, "interactive confirmation required") {
		t.Errorf("%d %s", code, last)
	}
	if code, last := m.run("10 0", "-g", "--yes", "x@1.0.0", "y@1.0.0"); code != 0 {
		t.Errorf("--yes: %d %s", code, last)
	}
}

func TestInstallAtTheTerminal(t *testing.T) {
	m := newInstaller(t)
	const question = "safe: install with `npm install -g x@1.0.0`? [y/N]"
	if code, screen := m.answer("0", "n\n", "-g", "x@1.0.0"); code != 1 || !strings.Contains(screen, question) || !strings.Contains(screen, "install cancelled") {
		t.Errorf("no: %d\n%s", code, screen)
	}
	m.wantCalls("audit x@1.0.0")
	if code, screen := m.answer("0", "y\nn\n", "-g", "x@1.0.0"); code != 0 || !strings.Contains(screen, "trust x@1.0.0 for future") {
		t.Errorf("yes, without the trust: %d\n%s", code, screen)
	}
	m.wantCalls("audit x@1.0.0", "npm install -g x@1.0.0")
	if code, screen := m.answer("0", "y\ny\n", "-g", "x@1.0.0"); code != 0 {
		t.Errorf("yes, with the trust: %d\n%s", code, screen)
	}
	m.wantCalls("audit x@1.0.0", "npm install -g x@1.0.0", "safe-run host-allow add x@1.0.0")
}

// What did not install is not trusted.
func TestTrustFollowsTheInstall(t *testing.T) {
	m := newInstaller(t)
	m.write("npm-status", "7")
	if code, _ := m.run("0", "-g", "--trust-host", "--yes", "x@1.0.0"); code != 7 {
		t.Errorf("the status of npm is lost: %d", code)
	}
	m.wantCalls("audit x@1.0.0", "npm install -g x@1.0.0")
	if code, last := m.run("0", "--trust-host", "x@1.0.0", "y"); code != 1 || !strings.Contains(last, "refusing to trust y") {
		t.Errorf("%d %s", code, last)
	}
	m.wantCalls()
}

// An answer about a package holds for the command: its gate reads the line a
// second time and must not ask again.
func TestOneAnswerPerPackage(t *testing.T) {
	m := newInstaller(t)
	code, screen := m.answer("11", "y\ny\nn\n", "-g", "x@1.0.0")
	if code != 0 || strings.Count(screen, "proceed without the behavioral signal?") != 1 || strings.Contains(screen, "sandbox") {
		t.Errorf("%d\n%s", code, screen)
	}
	m.wantCalls("audit x@1.0.0", "npm install -g x@1.0.0")
}

func TestTheSandboxStandsInForAMissingSignal(t *testing.T) {
	m := newInstaller(t)
	for _, outage := range []string{"11", "12"} {
		code, screen := m.answer(outage+" "+outage, "\n", "--host", "x@1.0.0", "y@1.0.0")
		if code != 0 || strings.Count(screen, "sandbox instead? [Y/n]") != 1 || !strings.Contains(screen, "Y runs: safe run install -w -n x@1.0.0 y@1.0.0") {
			t.Errorf("%s, enter: %d\n%s", outage, code, screen)
		}
		m.wantCalls("audit x@1.0.0", "audit y@1.0.0", "safe-run install -w -n x@1.0.0 y@1.0.0")
		m.wantDecision("SOCKET_FAIL_SANDBOX_ROUTE_ACTIVE")

		code, screen = m.answer(outage, "n\ny\nn\n", "--host", "x@1.0.0")
		if code != 0 || strings.Contains(screen, "[y/N] proceed") || strings.Contains(screen, "without Socket scores?") {
			t.Errorf("%s, no: %d\n%s", outage, code, screen)
		}
		m.wantCalls("audit x@1.0.0", "npm install x@1.0.0")
	}
	// A block of the next package still stops what goes to the sandbox.
	if code, screen := m.answer("11 2", "\n\n", "--host", "x@1.0.0", "y@1.0.0"); code == 0 {
		t.Errorf("a blocked package went on\n%s", screen)
	}
}

// npm leaves the word after a switch, or after an option it does not know, a
// package. The first audit reads the line as the gate does.
func TestTheFirstReadingIsNpms(t *testing.T) {
	m := newInstaller(t)
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"--filter", "sample@1.0.0"}, []string{"audit sample@1.0.0"}},
		{[]string{"--filter", "sample@1.0.0", "x@1.0.0"}, []string{"audit sample@1.0.0", "audit x@1.0.0"}},
		{[]string{"--registry", "https://r.example", "x@1.0.0"}, []string{"audit x@1.0.0"}},
		{[]string{"alias@npm:x@1.0.0"}, []string{"audit x@1.0.0"}},
	} {
		code, last := m.run("0 0", append([]string{"--host", "--yes"}, c.args...)...)
		started := slices.DeleteFunc(m.calls(), func(call string) bool { return !strings.HasPrefix(call, "audit") })
		if code == 100 && len(started) == 0 {
			continue // the gate refuses the line before anything is asked
		}
		if code != 0 || !slices.Equal(started, c.want) {
			t.Errorf("%q: %d %s\n%q", c.args, code, last, started)
		}
	}
	if code, last := m.run("0", "--host", "--registry", "https://r.example"); code != 1 || !strings.Contains(last, "usage: safe install --host") {
		t.Errorf("no package: %d %s", code, last)
	}
}

func TestInstallLines(t *testing.T) {
	m := newInstaller(t)
	for _, c := range []struct {
		args string
		want string
	}{
		{"--project --sandbox", "--project cannot be used with --sandbox"},
		{"--project -g", "it cannot be combined with"},
		{"--project x@1.0.0", "takes no package arguments (got: x@1.0.0)"},
		{"--sandbox --trust-host x@1.0.0", "--trust-host cannot be used with --sandbox"},
		{"--manager cargo x", "unsupported install manager: cargo"},
		{"--project", "found no manifest"},
	} {
		if code, last := m.run("0", strings.Fields(c.args)...); code != 1 || !strings.Contains(last, c.want) {
			t.Errorf("%s: %d %s", c.args, code, last)
		}
		m.wantCalls()
	}
	for _, args := range []string{"x@1.0.0", "--sandbox x@1.0.0"} {
		m.run("0", strings.Fields(args)...)
		m.wantCalls("safe-run install x@1.0.0")
	}
	m.run("0", "--allow-scripts", "x@1.0.0")
	m.wantCalls("safe-run install --allow-scripts x@1.0.0")
}

func document(verdict string, critical int) string {
	return fmt.Sprintf(`{"verdict":%q,"audit_totals":{"critical":%d,"high":0},"cve_scan":{"critical":%d,"high":0},"tool_status":{},"ecosystem_audits":[]}`, verdict, critical, critical)
}

func TestProjectAudit(t *testing.T) {
	m := newInstaller(t)
	m.write("project/package.json", "{}")
	for _, c := range []struct {
		status, document, args string
		code                   int
		decision, last         string
	}{
		{"0", document("GO", 0), "", 0, "PROCEED", ""},
		{"0", document("WARN", 0), "", 102, "REFUSED_WARN", "needs operator review"},
		{"0", document("WARN", 0), "--yes", 0, "ACCEPTED_WARN", ""},
		{"0", document("BLOCK", 2), "--yes", 104, "REFUSED_BLOCK", "critical advisories"},
		{"3", document("GO", 0), "", 100, "REFUSED_SCAN_UNREADABLE", "exited 3 after writing its result"},
		{"3", "", "", 100, "REFUSED_SCAN_UNREADABLE", "failed (exit 3) and produced no result"},
		{"0", "", "", 100, "REFUSED_SCAN_UNREADABLE", "produced no result document"},
		{"0", `{"verdict":"FINE"}`, "", 100, "REFUSED_SCAN_UNPARSEABLE", "not readable as a verdict"},
	} {
		m.write("document", c.document)
		code, last := m.run(c.status, strings.Fields(c.args)...)
		if code != c.code || !strings.Contains(last, c.last) {
			t.Errorf("%+v: %d %s", c, code, last)
		}
		m.wantDecision(c.decision)
		if calls := m.calls(); len(calls) != 1 || !strings.HasPrefix(calls[0], "safe-audit repo-audit . --deps-only --allow-missing-tools --result-out ") {
			t.Errorf("started %q", calls)
		}
	}
	m.write("document", document("GO", 0))
	m.run("0")
	if out := m.read("stdout"); !strings.Contains(out, "manifests: package.json\n") || !strings.Contains(out, "details:   /published\n") || !strings.Contains(out, "  Not scanned: /mnt/share\n") {
		t.Errorf("the report:\n%s", out)
	}
	if code, screen := m.answer("0", "n\n"); code != 1 || !strings.Contains(screen, "project audit not accepted") {
		t.Errorf("no: %d\n%s", code, screen)
	}
	if code, screen := m.answer("0", "y\n"); code != 0 {
		t.Errorf("yes: %d\n%s", code, screen)
	}
}
