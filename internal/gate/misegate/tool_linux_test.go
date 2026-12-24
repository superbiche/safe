package misegate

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
	if len(os.Args) > 4 && os.Args[1] == "gate" { // bin/safe, as mise starts it
		os.Exit(g.Dispatch(os.Args[2], os.Args[4:]))
	}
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
[ "$1 $2" != "--no-config plugins" ] || exit 0
case "$1" in
ls) echo '{}'; exit ;;
config)
  project=$root/project/mise.toml system=${MISE_SYSTEM_CONFIG_FILE:-$root/system.toml}
  if [ "$2" = ls ]; then
    list=
    for file in "$project" "$system"; do [ ! -f "$file" ] || list="$list${list:+,}{\"path\":\"$file\"}"; done
    echo "[$list]"
  elif [ $# = 4 ]; then
    cat "$4"
  else
    grep -q "^\[$5\]" "$4" && sed "0,/^\[$5\]/d" "$4"
  fi
  exit ;;
plugins) echo p2; exit ;; # named by the configuration, not installed
tasks) echo "[]"; exit ;;
env)
  # The directories of the project, of the system configuration, of the tools.
  first=
  [ ! -d "$root/project/own" ] || first=$root/project/own:
  [ -z "$MISE_SYSTEM_CONFIG_FILE" ] || first=$first$(sed -n 's/^_.path = \["\(.*\)"\]$/\1/p' "$MISE_SYSTEM_CONFIG_FILE"):
  [ -z "$first" ] || { echo "{\"PATH\":\"$first$root/tools\"}"; exit; }
  cat "$root/mise-env"; exit ;;
tool) echo '{"tool_options":{}}'; exit ;;
settings) case "$3" in npm.package_manager) echo auto ;; *) echo true ;; esac; exit ;;
registry) echo "npm:$3"; exit ;;
esac
echo "mise $*"
[ -z "$MISE_SYSTEM_CONFIG_FILE" ] || echo "with the wrappers first"
[ ! -f "$root/fail" ] || case "$*" in *true) exit 7 ;; esac
# A project can take the marks of an agent out of the environment. npm comes
# from the version of the project.
if [ "$1" = exec ] || [ "$1" = x ]; then
  while [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done
  shift
  case "$*" in *"/safe gate "*) 
    [ -z "$MISE_ACTIVATE_AGGRESSIVE" ] || PATH=$root/selected:$PATH
    PATH=$PATH:$root/selected FROM_MISE=yes exec env -u CLAUDECODE "$@" ;; esac
fi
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
echo "${0#"$root"/} $* mise=$FROM_MISE agent=$CLAUDECODE scripts=$npm_config_ignore_scripts first=$MISE_ACTIVATE_AGGRESSIVE"
exit 7
`

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// play gates one mise command in the project of root.
func play(t *testing.T, root, args string, env []string) (code int, out, said string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, map[string]string{"bin/safe": "#!/bin/sh\n" + childVariable + "=" + root + " exec " + exe + " \"$@\"\n"})
	cmd := exec.Command(exe, strings.Fields(args)...)
	cmd.Dir = root + "/project"
	cmd.Env = append([]string{"PATH=" + root + "/tools:/usr/bin:/bin", "HOME=" + root + "/home", childVariable + "=" + root}, env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Run()
	return cmd.ProcessState.ExitCode(), stdout.String(), stderr.String()
}

func TestTool(t *testing.T) {
	// Another npm is on the caller's PATH.
	const first = `/bin/sh -c unset MISE_ACTIVATE_AGGRESSIVE; exec "$@" safe `
	for _, test := range []struct {
		name, args, npmrc, miseEnv string
		env                        []string
		code                       int
		out, audited               string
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
		{name: "mise starts the gate of npm, which starts the npm mise selected",
			args: "exec -- npm rebuild", npmrc: "ignore-scripts=true\n", code: 7,
			out: "mise exec -- " + first + "ROOT/bin/safe gate npm -- rebuild\nselected/npm rebuild mise=yes agent= scripts=true first=\n"},
		{name: "no hold when the operator lets scripts run",
			args: "x -- npm rebuild", npmrc: "fund=false\n", code: 7,
			out: "mise x -- " + first + "ROOT/bin/safe gate npm -- rebuild\nselected/npm rebuild mise=yes agent= scripts= first=\n"},
		{name: "the agent stays an agent",
			args: "exec -- npm rebuild", env: []string{"CLAUDECODE=1"}, code: 7,
			out: "mise exec -- " + first + "/usr/bin/env CLAUDECODE=1 ROOT/bin/safe gate npm -- rebuild\nselected/npm rebuild mise=yes agent=1 scripts= first=\n"},
		{name: "the caller's own order of programs",
			args: "exec -- npm rebuild", env: []string{"MISE_ACTIVATE_AGGRESSIVE=1"}, code: 7,
			out: "mise exec -- ROOT/bin/safe gate npm -- rebuild\nselected/npm rebuild mise=yes agent= scripts= first=1\n"},
		{name: "the wrappers stay in front",
			args: "exec -- npm rebuild", env: []string{"PATH=ROOT/bin:ROOT/tools:/usr/bin:/bin"}, code: 7,
			out: `mise exec -- /bin/sh -c unset MISE_ACTIVATE_AGGRESSIVE; PATH=$1:$PATH; shift; exec "$@" safe ROOT/bin ROOT/bin/safe gate npm -- rebuild` +
				"\nselected/npm rebuild mise=yes agent= scripts= first=\n"},
		{name: "a sandbox that hides the files of safe",
			args: "exec --deny-read -- npm rebuild", code: 102},
		{name: "a sandbox that does not concern safe",
			args: "exec --deny-all -- node x", out: "mise exec --deny-all -- node x\n"},
		{name: "a refusal is the last thing that happens",
			args: "exec -- npm exec bad@1.0.0", code: 100, out: "mise exec -- " + first + "ROOT/bin/safe gate npm -- exec bad@1.0.0\n", audited: "bad@1.0.0\n"},
		{name: "an inner command of another manager is gated",
			args: "exec -- cargo install bad@1.0.0", code: 100, out: "mise exec -- " + first + "ROOT/bin/safe gate cargo -- install bad@1.0.0\n", audited: "bad@1.0.0\n"},
		{name: "a manager's second name is gated",
			args: "exec -- pnx bad@1.0.0", code: 100, out: "mise exec -- " + first + "ROOT/bin/safe gate pnx -- bad@1.0.0\n", audited: "bad@1.0.0\n"},
		{name: "so is a manager behind corepack",
			args: "exec -- corepack pnpm@9.0.0 dlx bad@1.0.0", code: 100, audited: "pnpm@9.0.0\nbad@1.0.0\n",
			out: "mise exec -- " + first + "ROOT/bin/safe gate corepack -- pnpm@9.0.0 dlx bad@1.0.0\n"},
		{name: "what the gate holds back reaches pnpm",
			args: "exec -- pnpm add -g cowsay@1.5.0", audited: "cowsay@1.5.0\n",
			out: "mise exec -- " + first + "ROOT/bin/safe gate pnpm -- add -g cowsay@1.5.0\npnpm save-types=false verify=warn\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			if test.miseEnv == "" {
				test.miseEnv = "{}"
			}
			write(t, root, map[string]string{
				"bin/safe-audit": auditor, "tools/mise": mise, "tools/npm": npm, "tools/cargo": npm, "tools/pnx": npm, "tools/corepack": npm,
				"tools/pnpm": "#!/bin/sh\necho \"pnpm save-types=$pnpm_config_save_types verify=$pnpm_config_verify_deps_before_run\"\n", "selected/npm": npm, "home/.npmrc": test.npmrc, "mise-env": test.miseEnv,
				"config/run/config.json": `{"install":{"project_lane":false}}`, "project/package.json": "{}",
			})
			for i := range test.env {
				test.env[i] = strings.ReplaceAll(test.env[i], "ROOT", root)
			}
			code, out, said := play(t, root, test.args, test.env)
			audited, _ := os.ReadFile(root + "/audited")
			out = strings.ReplaceAll(out, root, "ROOT")
			if code != test.code || out != test.out || string(audited) != test.audited {
				t.Errorf("code %d, want %d\nout %q\nwant %q\naudited %q, want %q\nstderr %s", code, test.code, out, test.out, audited, test.audited, said)
			}
		})
	}
}

// The package managers of [deps] start with safe's wrappers before the tools of
// mise, and the programs of the command itself do not.
func TestToolLeadsTheProvidersToTheWrappers(t *testing.T) {
	const (
		wrapper = "#!/bin/sh\n# safe-gate-wrapper v1 tool=npm\n"
		auto    = "[deps]\nnpm = { auto = true }\n"
		first   = "mise exec -- /usr/bin/true\nwith the wrappers first\n"
	)
	for _, test := range []struct {
		name, args string
		files      map[string]string
		env        []string
		code       int
		out, said  string
	}{
		{name: "deps", args: "deps", out: "mise deps\nwith the wrappers first\n"},
		{name: "exec", args: "exec -- node x", out: first + "mise exec --no-deps -- node x\n"},
		{name: "a task", args: "build --x", out: first + "mise run --no-deps build --x\n"},
		{name: "a command that cannot leave them out", args: "watch build", out: "mise watch build\nwith the wrappers first\n"},
		{name: "a provider that fails ends the command", args: "exec -- node x", files: map[string]string{"fail": ""}, code: 7, out: first},
		{name: "nothing automatic", args: "exec -- node x", files: map[string]string{"project/mise.toml": "[deps]\nnpm = {}\n"}, out: "mise exec -- node x\n"},
		{name: "what deps would run", args: "deps --list", out: "mise deps --list\n"},
		{name: "a provider without a package manager of safe", args: "deps", files: map[string]string{"project/mise.toml": "[deps]\nx = { run = \"make\" }\n"}, out: "mise deps\n"},
		{name: "the project's own program is first", args: "deps", files: map[string]string{"project/own/npm": "#!/bin/sh\n"}, code: 102, said: "/project/own/npm before safe's wrapper"},
		{name: "another program of the project is", args: "deps", files: map[string]string{"project/own/pnpm": "#!/bin/sh\n"}, out: "mise deps\nwith the wrappers first\n"},
		{name: "a system configuration", args: "exec -- node x", files: map[string]string{"system.toml": ""}, code: 102, said: "in place of the system configuration"},
		{name: "a missing wrapper", args: "deps", files: map[string]string{"bin/npm": "#!/bin/sh\n"}, out: "mise deps\nwith the wrappers first\n", said: "no wrapper for npm"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{
				"bin/safe-audit": auditor, "bin/npm": wrapper, "tools/mise": mise, "tools/npm": npm, "mise-env": "{}",
				"home/.npmrc": "", "project/mise.toml": auto,
			})
			write(t, root, test.files)
			// The second run finds the directory the first one made.
			for range 2 {
				code, out, said := play(t, root, test.args, test.env)
				if code != test.code || out != test.out || !strings.Contains(said, test.said) || test.said == "" && said != "" {
					t.Errorf("code %d, want %d\nout %q\nwant %q\nstderr %s", code, test.code, out, test.out, said)
				}
				if code == 102 && strings.Count(said, "\n") != 1 {
					t.Errorf("a refusal is one line: %q", said)
				}
			}
			if left, _ := filepath.Glob(root + "/cache/.mise-front-*"); len(left) > 0 {
				t.Errorf("left behind: %q", left)
			}
		})
	}
}

func TestToolRefusesPluginCodeWithoutAnOperator(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{
		"bin/safe-audit": auditor, "tools/mise": mise, "tools/npm": npm, "home/.npmrc": "", "mise-env": "{}",
		"project/mise.toml": "[plugins]\np2 = \"https://user:hunter2@x.example/p2\"\n",
	})
	code, out, said := play(t, root, "install", nil)
	if code != 102 || out != "" || !strings.Contains(said, "the plugin p2 (") || strings.Contains(said, "hunter2") || strings.Count(said, "\n") != 1 {
		t.Errorf("code %d, out %q, said %q", code, out, said)
	}
	log, _ := os.ReadFile(root + "/data/run/audit.log")
	if !strings.Contains(string(log), "REFUSED_MISE_PLUGIN_NONTTY") || strings.Contains(string(log), "hunter2") {
		t.Errorf("the log says %q", log)
	}
}

// typed gates one mise command at a terminal where the operator types.
func typed(t *testing.T, root, args, answer string) (code int, screen string) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	defer master.Close()
	var unlock, number int32
	for request, value := range map[uintptr]*int32{syscall.TIOCSPTLCK: &unlock, syscall.TIOCGPTN: &number} {
		if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, master.Fd(), request, uintptr(unsafe.Pointer(value))); errno != 0 {
			t.Fatal(errno)
		}
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	write(t, root, map[string]string{"bin/safe": "#!/bin/sh\n" + childVariable + "=" + root + " exec " + exe + " \"$@\"\n"})
	cmd := exec.Command(exe, strings.Fields(args)...)
	cmd.Dir = root + "/project"
	cmd.Env = []string{"PATH=" + root + "/tools:/usr/bin:/bin", "HOME=" + root + "/home", childVariable + "=" + root}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	slave.Close()
	io.WriteString(master, answer)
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
		t.Fatal("the terminal stayed open")
	}
	return cmd.ProcessState.ExitCode(), screen
}

func TestTheOperatorDecidesAtTheTerminal(t *testing.T) {
	for _, test := range []struct {
		name, args, answer, config string
		code                       int
		says, runs, logs           string
	}{
		{"a plugin, yes", "install", "y\n", "[plugins]\np2 = \"https://x.example/p2\"\n", 0, "fetch and run it, this once?", "mise install\n", "MISE_PLUGIN_TTY_OVERRIDE"},
		{"a plugin, no", "install", "n\n", "[plugins]\np2 = \"https://x.example/p2\"\n", 100, "you declined", "", "REFUSED_MISE_PLUGIN_DECLINED"},
		{"providers, yes", "exec -- node x", "y\n", "[deps]\nnpm = { auto = true }\n", 0, "anyway, this once?", "mise exec -- /usr/bin/true\nmise exec --no-deps -- node x\n", "MISE_DEPS_TTY_OVERRIDE"},
		{"a sandbox, yes", "exec --deny-all -- npm rebuild", "y\n", "", 0, "in the sandbox anyway, this once?", "mise exec --deny-all -- npm rebuild\n", "MISE_SANDBOX_TTY_OVERRIDE"},
		{"the gate behind mise asks too", "exec -- npm rebuild --ignore-scripts=false", "y\n", "", 7, "[y/N]", "tools/npm rebuild --ignore-scripts=false mise=yes", ""},
		{"providers, no", "deps", "\n", "[deps]\nnpm = {}\n", 100, "you declined", "", "REFUSED_MISE_DEPS_DECLINED"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, map[string]string{
				"bin/safe-audit": auditor, "tools/mise": mise, "tools/npm": npm, "home/.npmrc": "", "mise-env": "{}",
				"bin/npm":     "#!/bin/sh\n# safe-gate-wrapper v1 tool=npm\n",
				"system.toml": "", "project/mise.toml": test.config,
			})
			code, screen := typed(t, root, test.args, test.answer)
			log, _ := os.ReadFile(root + "/data/run/audit.log")
			if code != test.code || !strings.Contains(screen, test.says) || !strings.Contains(screen, test.runs) || test.runs == "" && strings.Contains(screen, "\nmise ") || !strings.Contains(string(log), test.logs) {
				t.Errorf("code %d, want %d\nscreen %q\nlog %s", code, test.code, screen, log)
			}
		})
	}
}
