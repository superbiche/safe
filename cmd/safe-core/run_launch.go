package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runcli"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

// The shell replaces itself with this final delegate. The supplied path or
// pin is an expectation, never authority to run an arbitrary command.
func runLaunch(args []string, in io.Reader, out, stderr io.Writer) int {
	return launchWithEnvironment(args, in, out, stderr, launchEnvironment)
}

func runnerLabel(kind string) string {
	return map[string]string{"npm": "npx", "bun": "bunx", "uv": "uvx", "pipx": "pipx"}[kind]
}

func launchWithEnvironment(args []string, in io.Reader, out, stderr io.Writer, receive func() ([]string, error)) int {
	if len(args) < 4 || runnerLabel(args[2]) == "" {
		return 2
	}
	var p packageRequest
	if args[0] == "gate" {
		if !runcli.GatedTool(args[1]) || (args[3] != "0" && args[3] != "1") {
			return 2
		}
	} else {
		if len(args) < 7 || (args[0] != "local" && args[0] != "host") || (args[2] != "npm" && args[2] != "bun") {
			return 2
		}
		var ok bool
		p, ok = parsePackageRequest(args[2], args[3:7])
		if !ok {
			return 2
		}
	}
	r, err := loadRoots()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 100
	}
	dir := r.Config + "/run"
	want := packageRoute{tier: args[0], detail: args[1]}
	if want.tier != "gate" && p.decide(dir) != want {
		return launchChanged(stderr)
	}
	env, err := receive()
	pathIndex, caller := launchPath(env)
	if err != nil || pathIndex < 0 {
		fmt.Fprintln(stderr, runError+"BLOCKED: cannot restore the delegate environment; rerun install.sh and retry")
		return 100
	}
	context := "non-tty"
	if terminalFile(in) && terminalFile(out) {
		context = "interactive"
	}
	if want.tier == "gate" {
		return launchGate(r, want.detail, runnerLabel(args[2]), context, args[3] == "1", caller, env, args[4:], stderr)
	}
	if want.tier == "local" {
		if !launchAudit(r, stderr, runnerLabel(p.kind), p.name+"@local", "LOCAL_BIN", context, "OK", "bin="+want.detail) {
			return 1
		}
		env[pathIndex] = "PATH=" + filepath.Dir(want.detail) + ":" + caller
		if p.decide(dir) != want {
			return launchChanged(stderr)
		}
		err := syscall.Exec(want.detail, append([]string{want.detail}, args[7:]...), env)
		fmt.Fprintln(stderr, runError+"cannot execute local project binary; check its permissions and interpreter")
		if errors.Is(err, os.ErrNotExist) {
			return 127
		}
		return 126
	}

	return p.launchHost(r, want, context, args[7:], caller, env, in, out, stderr)
}

func launchGate(r roots.Roots, tool, label, context string, flags bool, path string, env, args []string, stderr io.Writer) int {
	self := r.Bin + "/safe-run"
	target, decision := runprobe.GateTarget(tool, path, self)
	if decision != "GATE_DELEGATION" {
		launchAudit(r, stderr, label, tool+"@gate", "REJECTED", context, decision, "target="+target)
		switch decision {
		case "GATE_TARGET_SELF":
			fmt.Fprintf(stderr, "%sBLOCKED: %s resolves to safe run itself; rerun install.sh, then invoke %s plainly\n", runError, tool, tool)
		case "GATE_TARGET_UNREADABLE":
			fmt.Fprintf(stderr, "%sBLOCKED: %s — %q could not be read, so safe cannot tell whether it is its gate wrapper; nothing was started; run the command again, and if that file still cannot be read, rerun install.sh\n", runError, tool, target)
		default:
			fmt.Fprintf(stderr, "%sBLOCKED: %s is not gate-bound on PATH; rerun install.sh, then invoke %s plainly\n", runError, tool, tool)
		}
		return 100
	}
	if !launchAudit(r, stderr, label, tool+"@gate", "DELEGATED", context, decision, "target="+target) {
		return 1
	}
	if flags {
		fmt.Fprintln(stderr, runInfo+"sandbox flags do not apply when delegating to the gate")
	}
	// Logging may have waited on a writer. Do not follow a changed route.
	if current, status := runprobe.GateTarget(tool, path, self); current != target || status != decision {
		fmt.Fprintf(stderr, "%sBLOCKED: %s gate target changed; check PATH and rerun install.sh\n", runError, tool)
		return 100
	}
	err := syscall.Exec(target, append([]string{target}, args...), env)
	fmt.Fprintf(stderr, "%scannot execute %s gate wrapper; check its interpreter and rerun install.sh\n", runError, tool)
	if errors.Is(err, os.ErrNotExist) {
		return 127
	}
	return 126
}

func launchPath(env []string) (int, string) {
	for i, entry := range env {
		if value, ok := strings.CutPrefix(entry, "PATH="); ok {
			return i, value
		}
	}
	return -1, ""
}

func (p packageRequest) launchHost(r roots.Roots, want packageRoute, context string, args []string, caller string, env []string, in io.Reader, out, stderr io.Writer) int {
	dir := r.Config + "/run"
	file := dir + "/config.json"
	saved, err := linkedNPX(file)
	if err != nil {
		fmt.Fprintln(stderr, runError+"BLOCKED — cannot read runner configuration; check "+file+"; details: safe explain")
		return 100
	}
	if strings.Contains(saved, "/.volta/") {
		fmt.Fprintln(stderr, runWarning+"configured npx_real points into a retired Volta install (ignored, remove the stale setting from config.json)")
	}
	source, runner := runprobe.HostNPX(saved, caller, env)
	switch source {
	case "linked", "mise":
	case "relative":
		fmt.Fprintln(stderr, runError+"BLOCKED: npx — a version manager found through a relative PATH entry (mise): put its absolute directory first on PATH or run safe run link; details: safe explain")
		return 100
	case "unreadable":
		fmt.Fprintln(stderr, runError+"BLOCKED: npx — "+runner+" could not be read; make it readable or run safe run link; details: safe explain")
		return 100
	case "relative-runner":
		fmt.Fprintln(stderr, runError+"BLOCKED: npx — configured runner path must be absolute; run safe run link; details: safe explain")
		return 100
	default:
		fmt.Fprintln(stderr, runError+"real npx not configured. Run: safe run link")
		return 1
	}
	// mise may have waited while another writer changed either the pin
	// or the configured runner. Do not silently switch to a different one.
	if current, err := linkedNPX(file); err != nil || current != saved || p.decide(dir) != want {
		return launchChanged(stderr)
	}
	spec, decision := p.name+"@"+want.detail, "OK"
	if !p.explicit || p.version == "latest" {
		decision = "HOST_ALLOW_PINNED pinned=" + want.detail
		fmt.Fprintln(stderr, runInfo+"host-allow: substituting pinned version "+spec)
	}
	if !launchAudit(r, stderr, "npx", spec, "HOST_ALLOW", context, decision, "") {
		return 1
	}
	fmt.Fprintln(stderr, runInfo+"host-allow: running "+spec+" on host with --ignore-scripts")
	argv := []string{"--yes", "--ignore-scripts", "--package=" + spec, "--", filepath.Base(p.name)}
	cmd := exec.Command(runner, append(argv, args...)...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, in, out, stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, runError+"cannot start npx; check the configured runner and interpreter")
		return 126
	}
	err = cmd.Wait()
	zone, zoneErr := systemZone()
	if zoneErr != nil || runhistory.Append(r.Data+"/audit/host-allow-log.jsonl", "execution", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), p.name, want.detail, "npx"}) != nil {
		fmt.Fprintln(stderr, runError+"npx already ran; cannot append execution log, check the log before retrying")
		if err == nil {
			return 1
		}
	}
	if err == nil {
		return 0
	}
	if status, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return cmd.ProcessState.ExitCode()
}

func launchAudit(r roots.Roots, stderr io.Writer, label, spec, tier, context, decision, extra string) bool {
	zone, err := systemZone()
	if err != nil || runhistory.Append(r.Data+"/run/audit.log", "audit", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), label, spec, tier, context, decision, extra}) != nil {
		fmt.Fprintln(stderr, runError+"cannot append runner audit log; command not started")
		return false
	}
	return true
}

func linkedNPX(file string) (string, error) {
	cfg, err := runconfig.Read(file)
	if err != nil {
		return "", err
	}
	return cfg.Setting("npx")
}

func launchChanged(stderr io.Writer) int {
	fmt.Fprintln(stderr, runError+"BLOCKED: package execution decision changed; check the blocklist, local binary, runner and host pin, then retry")
	return 100
}
