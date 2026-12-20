package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

type sandboxPackage struct {
	flags                runcli.Sandbox
	secrets              bool
	label, name, version string
	args                 []string
}

// Only the fixed prefix describes the launch. The tail has already passed
// the runner's separator handling and consists entirely of package arguments.
func sandboxRequest(args []string) (sandboxPackage, bool) {
	var p sandboxPackage
	if len(args) < 9 || args[8] == "" {
		return p, false
	}
	for _, v := range args[3:7] {
		if v != "0" && v != "1" {
			return p, false
		}
	}
	if args[1] != "" && args[1] != "22" && args[1] != "24" || args[2] != "" && args[2] != "312" && args[2] != "314" {
		return p, false
	}
	p.flags = runcli.Sandbox{Kind: args[0], Node: args[1], Python: args[2], Write: args[3] == "1", Network: args[4] == "1", Proxy: args[6] == "1"}
	p.secrets = args[5] == "1"
	p.label = map[string]string{"npm": "npx", "bun": "bunx", "uv": "uvx", "pipx": "pipx"}[args[0]]
	p.name, p.version, p.args = args[7], args[8], args[9:]
	pkg := runcli.ParsePackage(p.flags.Kind, p.name)
	return p, p.label != "" && pkg.Role == "bare" && pkg.Name == p.name
}

// The dispatcher's decision is not a new grant. Recheck the stores at
// the process boundary, including the scope wildcard and the npm host tier.
func sandboxEligible(dir string, p sandboxPackage, operator bool) bool {
	for _, file := range []string{"blocked", "host-allow"} {
		if file == "host-allow" && p.flags.Kind != "npm" {
			continue
		}
		doc, err := runconfig.Read(dir + "/" + file + ".json")
		if err != nil {
			return false
		}
		if doc["packages"] == nil || doc["packages"] == false {
			continue
		}
		rows, ok := doc["packages"].(map[string]any)
		if !ok {
			return false
		}
		if rows[p.name] != nil && rows[p.name] != false {
			return false
		}
		if file == "blocked" {
			for _, row := range rows {
				if _, ok := row.(map[string]any); !ok {
					return false
				}
			}
			if scope, _, ok := strings.Cut(p.name, "/"); ok && rows[scope+"/*"] != nil {
				return false
			}
		}
	}
	known, err := runconfig.SandboxKnown(dir+"/sandbox-known.json", p.name)
	return err == nil && (known || operator)
}

func runPackageSandbox(r roots.Roots, args []string, stdin io.Reader, out, stderr io.Writer) int {
	p, ok := sandboxRequest(args)
	if !ok {
		return 2
	}
	operator := operatorTerminal(stdin, os.Getenv) && terminalFile(out)
	if !sandboxEligible(r.Config+"/run", p, operator) {
		fmt.Fprintln(stderr, runError+"BLOCKED — cannot confirm sandbox eligibility; check the runner stores and retry with safe run at an operator terminal")
		return 100
	}
	engine := runprobe.PodmanPath()
	if engine == "" {
		fmt.Fprintln(stderr, runError+"podman not available. install podman or add "+p.name+" to host-allow.")
		return 1
	}
	s, rc := prepareSandbox(r, p.flags, p.secrets, engine, stdin, out, stderr)
	if rc != 0 {
		return rc
	}
	// Preparing the mount may have waited for an operator. Do not rely on
	// the earlier snapshot through that prompt or the local image probe.
	if !sandboxEligible(r.Config+"/run", p, operator) {
		fmt.Fprintln(stderr, runError+"BLOCKED — sandbox eligibility changed; check the runner stores and retry with safe run at an operator terminal")
		return 100
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer stop()
	return s.execute(ctx, r, p, stdin, out, stderr)
}

func (p sandboxPackage) command() []string {
	var cmd []string
	switch p.flags.Kind {
	case "npm":
		cmd = []string{"npx", "--yes", "--ignore-scripts", p.name + "@" + p.version}
	case "bun":
		cmd = []string{"bunx", p.name + "@" + p.version}
	case "uv":
		cmd = []string{"uvx", p.name + "==" + p.version}
	case "pipx":
		// The Python image needs a bootstrap step. Only fixed text is shell
		// source. Even an empty argument or a newline stays a positional word.
		cmd = []string{"sh", "-c", `pip install --quiet --root-user-action=ignore pipx && exec pipx run --spec "$@"`, "safe-pipx", p.name + "==" + p.version, p.name}
	}
	return append(cmd, p.args...)
}

var podmanID = regexp.MustCompile("^[0-9a-f]{64}$")

func (s sandboxLaunch) create(p sandboxPackage, stderr io.Writer) (string, error) {
	mount, base := s.Arguments()
	argv := append([]string{"create", "--pull=never"}, base...)
	argv = append(argv, "-v", s.cwd+":/work:Z,"+mount, "-w", "/work", "-e", "HOME=/root", "-e", "npm_config_ignore_scripts=true", "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "-e", "PYTHONUNBUFFERED=1", s.image)
	// Let a local create finish even on cancellation so cleanup knows the ID.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.engine, append(argv, p.command()...)...)
	cmd.Env, cmd.Stderr = s.env, stderr
	raw, err := cmd.Output()
	id := strings.TrimSuffix(string(raw), "\n")
	if !podmanID.MatchString(id) {
		return "", os.ErrInvalid
	}
	return id, err
}

func (s sandboxLaunch) remove(id string, stderr io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.engine, "rm", "--force", id)
	cmd.Env = s.env
	if cmd.Run() != nil {
		fmt.Fprintf(stderr, runWarning+"could not remove sandbox container %s; inspect it with podman ps -a\n", id)
	}
}

func (s sandboxLaunch) execute(ctx context.Context, r roots.Roots, p sandboxPackage, stdin io.Reader, out, stderr io.Writer) int {
	id, err := s.create(p, stderr)
	if id != "" {
		defer s.remove(id, stderr)
	}
	if err != nil {
		fmt.Fprintln(stderr, runError+"failed to create sandbox container")
		return 1
	}
	attach, label := "-a", "non-tty"
	if s.TTY {
		attach, label = "-ai", "interactive"
	}
	start := exec.CommandContext(ctx, s.engine, "start", attach, id)
	// Give the attached client a chance to restore the terminal. If it
	// ignores termination, WaitDelay bounds the wait before forced cleanup.
	start.Cancel = func() error { return start.Process.Signal(syscall.SIGTERM) }
	start.WaitDelay = 3 * time.Second
	start.Env, start.Stdin, start.Stdout, start.Stderr = s.env, stdin, out, stderr
	rc := 0
	if err := start.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			rc = exit.ExitCode()
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				rc = 128 + int(status.Signal())
			}
		} else {
			fmt.Fprintln(stderr, runError+"cannot start sandbox container")
			rc = 1
		}
	}
	extra := "skipped"
	if ctx.Err() == nil {
		extra = runprobe.ScanContainer(ctx, r, s.scannerEnv, id, stderr)
	}
	decision := "OK"
	if rc != 0 {
		decision = fmt.Sprintf("EXIT_%d", rc)
	}
	zone, err := systemZone()
	if err != nil || runhistory.Append(r.Data+"/run/audit.log", "audit", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), p.label, p.name + "@" + p.version, "SANDBOX", label, decision, "sbom_vulns=" + extra}) != nil {
		fmt.Fprintln(stderr, runError+"sandbox already ran; cannot append runner audit log")
		if rc == 0 {
			return 1
		}
	}
	return rc
}
