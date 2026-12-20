package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

// The shell has handled startup. Keep stdout and stdin attached to the
// caller. Only the core can write the completion receipt on fd 3.
func runContainer(verb string, args []string, stdin io.Reader, out, stderr io.Writer) int {
	// Bash passed this descriptor across exec. Do not pass it on to
	// either Podman invocation, even when the child stays in the background.
	syscall.CloseOnExec(3)
	receipt := os.NewFile(3, "container receipt")
	if receipt == nil {
		return 2
	}
	defer receipt.Close()
	if s, err := receipt.Stat(); err != nil || s.Mode()&os.ModeNamedPipe == 0 {
		return 2
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	var rc int
	switch verb {
	case "run-package":
		rc = runPackage(r, args, stdin, out, stderr)
	case "run-sandbox":
		// Previous runners already completed the preflight and usage edit.
		rc = runPackageSandbox(r, args, stdin, out, stderr)
	default:
		rc = nativeInstall(r, args, stdin, out, stderr)
	}
	return writeToolFields(receipt, []string{verb + "/1", strconv.Itoa(rc)})
}

func nativeInstall(r roots.Roots, args []string, stdin io.Reader, out, stderr io.Writer) int {
	p, words := runcli.InstallOperands(args)
	if len(words) == 0 {
		fmt.Fprintln(stderr, runError+"usage: safe run install [--allow-scripts] <pkg>@<version> [...]")
		return 1
	}
	if p.Proxy && !p.Network {
		fmt.Fprintln(stderr, "[safe run] WARNING: --proxy ignored because network is disabled")
		p.Proxy = false
	}
	for i, pkg := range p.Packages {
		word := words[i]
		switch pkg.Role {
		case "bare":
			words[i] = pkg.Name
		case "explicit":
			// A valid scope contains only the initial @. Skip it before splitting.
			_, version, _ := strings.Cut(strings.TrimPrefix(word, "@"), "@")
			words[i] = pkg.Name + "@" + version
		default:
			reason := "REJECTED: invalid package name: "
			if pkg.Role == "invalid-spec" {
				reason = "invalid package spec: "
				if strings.HasPrefix(word, "@") {
					reason = "invalid scoped package spec: "
				}
			}
			fmt.Fprintln(stderr, runError+reason+word)
			return 1
		}
	}
	engine := runprobe.PodmanPath()
	if engine == "" {
		fmt.Fprintln(stderr, runError+"podman not available")
		return 1
	}
	return installSandbox(r, p, words, engine, stdin, out, stderr)
}

type sandboxLaunch struct {
	runcli.Sandbox
	cwd, image, engine string
	env, scannerEnv    []string
}

// Both install and package execution use the same local-only engine,
// mount checks, resource limits and configured network environment.
func prepareSandbox(r roots.Roots, s runcli.Sandbox, secrets bool, engine string, stdin io.Reader, out, stderr io.Writer) (sandboxLaunch, int) {
	cwd, err := os.Getwd()
	if err != nil || strings.Contains(cwd, ":") {
		fmt.Fprintln(stderr, runError+"cannot use project directory as a Podman volume; use a path without a colon")
		return sandboxLaunch{}, 1
	}
	file := r.Config + "/run/config.json"
	cfg, err := runconfig.Read(file)
	warn, settingErr := cfg.Setting("warn-env")
	limits, limitErr := cfg.Limits(runtime.NumCPU())
	if err != nil || settingErr != nil || limitErr != nil {
		fmt.Fprintln(stderr, runError+"BLOCKED — cannot read runner configuration; check "+file+" and rerun install.sh if safe-core is out of date; details: safe explain")
		return sandboxLaunch{}, 100
	}
	interactive := terminalFile(stdin) && terminalFile(out)
	if warn == "true" && !secrets && !allowProjectMount(cwd, operatorTerminal(stdin, os.Getenv), stderr) {
		return sandboxLaunch{}, 1
	}
	for _, l := range limits {
		if l.Input == l.Value || (l.Key == "memory" && strings.ToLower(l.Input) == l.Value) || (l.Key == "ulimit_nofile" && l.Input+":"+l.Input == l.Value) {
			continue
		}
		fmt.Fprintf(stderr, runWarning+"invalid sandbox.%s=%s; using default %s\n", l.Key, l.Input, l.Value)
	}
	s.TTY = interactive
	if s.Kind == "npm" && s.Node != "22" {
		s.Engines = nodeEngine(cwd)
	}
	s.PIDs, s.Memory, s.CPUs, s.NoFile, s.Timeout = limits[0].Value, limits[1].Value, limits[2].Value, limits[3].Value, limits[4].Value
	image := runprobe.SandboxImage(s.Image())
	if image == "" {
		return sandboxLaunch{}, 2
	}
	if r.Cache == "" {
		fmt.Fprintln(stderr, runError+"missing sandbox cache root")
		return sandboxLaunch{}, 1
	}
	if err := os.MkdirAll(r.Cache+"/tmp", 0700); err != nil {
		fmt.Fprintln(stderr, runError+"cannot prepare the sandbox temporary directory")
		return sandboxLaunch{}, 1
	}
	env := runprobe.PodmanEnvironment(r, cfg, s.Network && s.Proxy)
	check := exec.Command(engine, "image", "exists", image)
	check.Env = env
	if check.Run() != nil {
		fmt.Fprintf(stderr, runError+"container image not pulled: %s\n  fix: podman pull %s\n", image, image)
		return sandboxLaunch{}, 1
	}
	return sandboxLaunch{s, cwd, image, engine, env, runprobe.PodmanEnvironment(r, cfg, false)}, 0
}

func installSandbox(r roots.Roots, p runcli.InstallPlan, words []string, engine string, stdin io.Reader, out, stderr io.Writer) int {
	s, rc := prepareSandbox(r, runcli.Sandbox{Kind: "npm", Write: p.Write, Network: p.Network, Proxy: p.Proxy}, p.Secrets, engine, stdin, out, stderr)
	if rc != 0 {
		return rc
	}
	label, decision := "non-tty", "NO_SCRIPTS"
	if s.TTY {
		label = "interactive"
	}
	if p.Scripts {
		decision = "ALLOW_SCRIPTS"
	}
	zone, err := systemZone()
	if err != nil || runhistory.Append(r.Data+"/run/audit.log", "audit", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), "install", strings.Join(words, " "), "SANDBOX", label, decision, ""}) != nil {
		fmt.Fprintln(stderr, runError+"cannot append runner audit log; install not started")
		return 1
	}
	if !p.Network {
		fmt.Fprintln(stderr, runInfo+"strict sandbox: network disabled — the install cannot reach any registry; pass -n/--network to allow it")
	}
	argv := installArguments(s.Sandbox, s.cwd, s.image, p.Scripts, words)
	cmd := exec.Command(engine, argv...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = s.env, stdin, out, stderr
	if err := cmd.Run(); err != nil {
		if !p.Network {
			fmt.Fprintln(stderr, runWarning+"the sandbox ran with networking disabled; a DNS/network error above (EAI_AGAIN, ENOTFOUND, ECONNREFUSED against a registry host) means the sandbox cut the network — re-run with -n/--network to allow it")
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal())
			}
			return exit.ExitCode()
		}
		fmt.Fprintln(stderr, runError+"cannot start podman")
		return 1
	}
	return 0
}

func installArguments(s runcli.Sandbox, cwd, image string, scripts bool, words []string) []string {
	mount, base := s.Arguments()
	argv := append([]string{"run", "--rm", "--pull=never"}, base...)
	argv = append(argv, "-v", cwd+":/work:Z,"+mount, "-w", "/work", "-e", "HOME=/root", image, "npm", "install")
	if !scripts {
		argv = append(argv, "--ignore-scripts")
	}
	return append(argv, words...)
}

// Read only a regular project manifest. A missing or unreadable engines
// declaration leaves the default image selection intact.
func nodeEngine(cwd string) string {
	raw, err := jsonfile.ReadRegular(cwd + "/package.json")
	var doc map[string]json.RawMessage
	var engines map[string]json.RawMessage
	var node string
	if err == nil && json.Unmarshal(raw, &doc) == nil && json.Unmarshal(doc["engines"], &engines) == nil {
		// The old jq reader also accepted a numeric major.
		var number json.Number
		if json.Unmarshal(engines["node"], &node) != nil && json.Unmarshal(engines["node"], &number) == nil {
			return number.String()
		}
	}
	return node
}

func allowProjectMount(cwd string, operator bool, stderr io.Writer) bool {
	var found []string
	for _, name := range []string{".env", ".env.local", ".env.production", ".env.development", ".envrc", "credentials.json", "gha-credentials.json", ".npmrc", ".aws/credentials"} {
		if _, err := os.Stat(cwd + "/" + name); err == nil {
			found = append(found, name)
		}
	}
	if len(found) == 0 {
		return true
	}
	notice := runWarning + "secret-like files in project dir: " + strings.Join(found, " ") + "\n" +
		runWarning + "  the sandboxed package will be able to read them through the project mount\n" +
		runWarning + "  pass -s/--allow-secrets to allow this without a prompt\n"
	fmt.Fprint(stderr, notice)
	if !operator {
		fmt.Fprintln(stderr, runError+"refusing to expose secret-like files in non-interactive mode")
		return false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot open operator terminal")
		return false
	}
	defer tty.Close()
	if !terminalFile(stderr) {
		if _, err := io.WriteString(tty, notice); err != nil {
			return false
		}
	}
	if _, err := io.WriteString(tty, "  Continue and expose these files? [y/N] "); err != nil {
		return false
	}
	answer, ok := readAnswerFrom(tty)
	if !ok || (answer != "y" && answer != "Y") {
		fmt.Fprintln(stderr, runError+"aborted")
		return false
	}
	return true
}
