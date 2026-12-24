package dispatch

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/gate"
)

func TestDoctorArguments(t *testing.T) {
	for _, args := range [][]string{{"--all"}, {"npm"}} {
		h, out, stderr := testHost(t)
		if code := Doctor(gate.New(h), args); code != 1 || out() != "" || !strings.Contains(stderr(), args[0]) {
			t.Errorf("%v: %d %s", args, code, stderr())
		}
	}
}

// doctorHost is an installation whose auditor answers what doctor asks.
func doctorHost(t *testing.T, config string, environ ...string) (*doctorReport, string) {
	t.Helper()
	h, _, _ := testHost(t, environ...)
	program(t, h.Dir+"/safe-audit", `case "$*" in
*tools-report*) echo '{"system_path":"/usr/bin","tools":[{"name":"socket","class":"scanner","path":"/opt/socket","present":true,"package":"socket","package_debian":"socket"}]}' ;;
*lockfile-support*) echo '{"scanner":"/x","ok":false,"formats":[],"unsupported":["go.sum"],"unknown":[],"note":""}' ;;
*capabilities*) echo '{"version":"1.2.3","capabilities":{"a":1}}' ;;
*) echo "safe-audit 1.2.3" ;; esac`)
	program(t, h.Dir+"/safe-run", "echo safe-run 1.2.3")
	program(t, h.Dir+"/safe-core", "echo 1.2.2")
	program(t, h.Dir+"/safe", `case "$*" in *trust-probe*) echo '{"manager":"found","read":true,"yes":false,"trusted_config_paths":[{"path":"/a\u001b[2J\u202eb","from":"settings"}]}' ;;
*readiness-probe*) echo '{"state":"not_ready","ready":false,"npm_version":"12.1.0","causes":[{"code":"old","detail":"a detail","remedy":"a remedy"}]}'; exit 1 ;;
"audit --no-init --version") echo "safe-audit 1.2.3" ;; *) echo other ;; esac`)
	if err := os.WriteFile(h.Roots.Config+"/run/config.json", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	report := diagnose(context.Background(), h)
	var human strings.Builder
	report.print(&human)
	return report, human.String()
}

func TestDoctor(t *testing.T) {
	report, human := doctorHost(t, `{"install":{"socket":{"mode":"always"}}}`, "LD_PRELOAD=x.so", "BASH_FUNC_npm%%=() { :; }", "SOCKET_API_KEY=private-value")
	for _, line := range []string{
		"  policy: always (install.socket.mode): every gated install reads Socket\n",
		"  cli: /opt/socket\n", "a token in the environment is ignored",
		"NOT HELD, set in this session (acts before any program of safe runs): LD_PRELOAD\n",
		"imports them): npm\n", `trusts every configuration file under: "/a\u001b[2J\u202eb" (its settings)`,
		"  safe core: DRIFT — installed safe-core version differs from safe 1.2.3; rerun install.sh\n",
		"  audit version parity: ok\n  run version parity: mismatch\n",
		"on, NOT READY for this machine (npm 12.1.0)\n    - a detail [old] — remedy: a remedy\n",
		"  osv lockfile formats: UNREADABLE — go.sum", "  osv-scanner extractor for go.sum",
	} {
		if !strings.Contains(human, line) {
			t.Errorf("no %q", line)
		}
	}
	if t.Failed() {
		t.Log(human)
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw)+human, "private-value") || strings.Contains(human, "\x1b") {
		t.Fatalf("a value of the environment or a control character: %v", err)
	}
	if report.Environment.Socket.Mode != "always" || !strings.Contains(string(raw), `"socket":{"mode":"always"`) {
		t.Error("the JSON does not state the Socket policy")
	}
}

func TestDoctorLaneOff(t *testing.T) {
	report, human := doctorHost(t, `{"install":{"project_lane":false,"socket":{"mode":"sometimes"}}}`)
	if report.Features.Lane != "off" || report.Features.Readiness.State != "off" || report.Environment.Socket.Mode != "auto" ||
		!strings.Contains(human, "npm project lane: off, by the operator's configuration") {
		t.Errorf("%+v\n%s", report.Features, human)
	}
}

func TestProbeLimit(t *testing.T) {
	h, _, _ := testHost(t)
	program(t, h.Dir+"/safe", "trap '' TERM\necho partial\n(trap '' TERM; sleep 30) &\nsleep 30")
	begin := time.Now()
	reading := readReadinessWithin(context.Background(), h, 1)
	if len(reading.Causes) != 1 || reading.Causes[0].Code != "readiness_timeout" || time.Since(begin) > 10*time.Second {
		t.Fatalf("%v %+v", time.Since(begin), reading)
	}
	if left, _ := os.ReadDir(h.Scratch()); len(left) != 0 {
		t.Errorf("the reading leaves %v", left)
	}
}

func TestReadComponents(t *testing.T) {
	h, _, _ := testHost(t)
	if r := readComponents(h.Dir); r.Present {
		t.Fatal("no record")
	}
	for text, want := range map[string]string{
		"schema=1\ncomponents=audit,run\n": `{"present":true,"readable":true,"schema":1,"components":["audit","run"]}`,
		"schema=2\ncomponents=audit\n":     `{"present":true,"readable":false,"schema":null,"components":[]}`,
		"schema=1\ncomponents=../x\n":      `{"present":true,"readable":false,"schema":null,"components":[]}`,
	} {
		if err := os.WriteFile(h.Dir+"/safe-components", []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(readComponents(h.Dir)); string(raw) != want {
			t.Errorf("%q gives %s", text, raw)
		}
	}
}
