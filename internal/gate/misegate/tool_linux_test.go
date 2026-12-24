package misegate

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/gate/npmgate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/roots"
)

const childVariable = "SAFE_MISE_GATE_TEST_ROOT"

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
	g.Tools["npm"] = npmgate.Run
	g.Tools["mise"] = Tool
	os.Exit(g.Dispatch("mise", os.Args[1:]))
}

// The auditor passes everything but a package whose name holds "bad".
const auditor = `#!/bin/sh
root=${0%/bin/*}
case "$1" in effective-sources) echo implicit-default; exit 0 ;; esac
while [ $# -gt 0 ]; do case "$1" in
package-audit) echo "$2" >>"$root/audited"; case "$2" in *bad*) exit 10 ;; esac; exit 0 ;;
esac; shift; done
exit 0
`

// mise answers the gate's questions, and prints the command it was started
// for with the script policy it got.
const mise = `#!/bin/sh
root=${0%/*/*}
[ "$1" != -C ] || shift 2
case "$1" in
ls) echo '{}'; exit ;;
env) cat "$root/mise-env"; exit ;;
tool) echo '{"tool_options":{}}'; exit ;;
settings) case "$3" in npm.package_manager) echo auto ;; *) echo true ;; esac; exit ;;
registry) echo "npm:$3"; exit ;;
esac
echo "mise $*"
env | grep -i '^npm_config' | sort
exit 0
`

const npm = `#!/bin/sh
root=${0%/*/*}
case "$1 $2" in
"--version ") echo 12.2.3; exit ;;
"config list")
  for a; do case "$a" in --cache=*) cache=${a#--cache=} ;; --json) json=1 ;; esac; done
  value=false; grep -qs '^ignore-scripts=true' "$HOME/.npmrc" && value=true
  if [ "$json" ]; then
    printf '{"ignore-scripts":%s,"userconfig":"%s/.npmrc","globalconfig":"%s/npmrc"}\n' "$value" "$HOME" "$root"
  else
    printf '; "user" config from %s/.npmrc\n\n; "cli" config from command line options\n\ncache = "%s"\n' "$HOME" "$cache"
  fi
  exit ;;
esac
echo "npm started by the gate, not by mise"
`

func TestTool(t *testing.T) {
	for _, test := range []struct {
		name, args, npmrc, miseEnv string
		env                        []string
		code                       int
		out, audited, said         string
	}{
		{name: "an install is audited, then mise runs it as typed",
			args: "install npm:cowsay@1.5.0", out: "mise install npm:cowsay@1.5.0\n", audited: "cowsay@1.5.0\n"},
		{name: "a refused package stops mise",
			args: "install npm:bad@1.0.0", code: 100, audited: "bad@1.0.0\n"},
		{name: "a script policy the caller widened does not reach mise",
			args: "install npm:cowsay@1.5.0", env: []string{"NPM_CONFIG_IGNORE_SCRIPTS=false", "npm_config_allow-scripts=x"},
			out: "mise install npm:cowsay@1.5.0\n", audited: "cowsay@1.5.0\n"},
		{name: "a command that installs nothing keeps the caller's environment",
			args: "install --help", env: []string{"npm_config_ignore_scripts=false"}, out: "mise install --help\nnpm_config_ignore_scripts=false\n"},
		{name: "the operator's ignore-scripts reaches the npm that mise starts",
			args: "exec -- npm rebuild", npmrc: "ignore-scripts=true\n", out: "mise exec -- npm rebuild\nnpm_config_ignore_scripts=true\n"},
		{name: "no hold when the operator lets scripts run",
			args: "exec -- npm rebuild", npmrc: "fund=false\n", out: "mise exec -- npm rebuild\n"},
		{name: "the inner command is gated",
			args: "exec -- npm exec bad@1.0.0", code: 100, audited: "bad@1.0.0\n"},
		{name: "a tool without a gate behind mise",
			args: "exec -- cargo install ripgrep", code: 100, said: "no routing table for 'cargo'"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.miseEnv == "" {
				test.miseEnv = "{}"
			}
			for name, content := range map[string]string{
				"bin/safe-audit": auditor, "tools/mise": mise, "tools/npm": npm, "home/.npmrc": test.npmrc, "mise-env": test.miseEnv,
				"config/run/config.json": `{"install":{"project_lane":false}}`, "project/package.json": "{}",
			} {
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(exe, strings.Fields(test.args)...)
			cmd.Dir = root + "/project"
			cmd.Env = append([]string{"PATH=" + root + "/tools:/usr/bin:/bin", "HOME=" + root + "/home", childVariable + "=" + root}, test.env...)
			var out, errs bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &errs
			cmd.Run()
			audited, _ := os.ReadFile(root + "/audited")
			if code := cmd.ProcessState.ExitCode(); code != test.code || out.String() != test.out || string(audited) != test.audited || !strings.Contains(errs.String(), test.said) {
				t.Errorf("code %d, want %d\nout %q\nwant %q\naudited %q, want %q\nstderr %s", code, test.code, out.String(), test.out, audited, test.audited, errs.String())
			}
		})
	}
}
