package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

func runnerLabel(kind string) string {
	return map[string]string{"npm": "npx", "bun": "bunx", "uv": "uvx", "pipx": "pipx"}[kind]
}

// delegate is the environment of the command this process becomes or starts:
// the caller's as it came, with its PATH.
type delegate struct {
	env       []string
	path      string
	pathIndex int
}

func (r *runner) delegate() delegate {
	env := r.h.Caller.ForDelegate()
	i := slices.IndexFunc(env, func(entry string) bool { return strings.HasPrefix(entry, "PATH=") })
	if i < 0 {
		i, env = len(env), append(env, "PATH=")
	}
	return delegate{env, env[i][len("PATH="):], i}
}

// launchLocal replaces this process with a command installed in the project.
// Its directory comes first on PATH, as npx does.
func (r *runner) launchLocal(p packageRequest, want packageRoute, args []string) int {
	if !launchAudit(r.r, r.stderr, runnerLabel(p.kind), p.name+"@local", "LOCAL_BIN", r.context(), "OK", "bin="+want.detail) {
		return 1
	}
	// Logging may have waited on a writer. Do not follow a changed route.
	if p.decide(r.config()) != want {
		return launchChanged(r.stderr)
	}
	d := r.delegate()
	d.env[d.pathIndex] = "PATH=" + filepath.Dir(want.detail) + ":" + d.path
	err := syscall.Exec(want.detail, append([]string{want.detail}, args...), d.env)
	fmt.Fprintln(r.stderr, runError+"cannot execute local project binary; check its permissions and interpreter")
	if errors.Is(err, os.ErrNotExist) {
		return 127
	}
	return 126
}

// launchGate replaces this process with the gate wrapper of a package manager.
func (r *runner) launchGate(tool string, flags bool, args []string) int {
	stderr, label, context := r.stderr, runnerLabel(r.plan.Kind), r.context()
	d := r.delegate()
	path := d.path
	self := r.r.Bin + "/safe-run"
	target, decision := runprobe.GateTarget(tool, path, self)
	if decision != "GATE_DELEGATION" {
		launchAudit(r.r, stderr, label, tool+"@gate", "REJECTED", context, decision, "target="+target)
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
	if !launchAudit(r.r, stderr, label, tool+"@gate", "DELEGATED", context, decision, "target="+target) {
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
	err := syscall.Exec(target, append([]string{target}, args...), d.env)
	fmt.Fprintf(stderr, "%scannot execute %s gate wrapper; check its interpreter and rerun install.sh\n", runError, tool)
	if errors.Is(err, os.ErrNotExist) {
		return 127
	}
	return 126
}

// launchHost runs the pinned version of an npm package on this host, without
// its install scripts.
func (r *runner) launchHost(p packageRequest, want packageRoute, args []string) int {
	stderr, dir := r.stderr, r.config()
	d := r.delegate()
	file := dir + "/config.json"
	saved, err := linkedNPX(file)
	if err != nil {
		fmt.Fprintln(stderr, runError+"BLOCKED — cannot read runner configuration; check "+file+"; details: safe explain")
		return 100
	}
	if strings.Contains(saved, "/.volta/") {
		fmt.Fprintln(stderr, runWarning+"configured npx_real points into a retired Volta install (ignored, remove the stale setting from config.json)")
	}
	source, runner := runprobe.HostNPX(saved, d.path, d.env)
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
	if !launchAudit(r.r, stderr, "npx", spec, "HOST_ALLOW", r.context(), decision, "") {
		return 1
	}
	fmt.Fprintln(stderr, runInfo+"host-allow: running "+spec+" on host with --ignore-scripts")
	argv := []string{"--yes", "--ignore-scripts", "--package=" + spec, "--", filepath.Base(p.name)}
	cmd := exec.Command(runner, append(argv, args...)...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = d.env, r.stdin, r.stdout, stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(stderr, runError+"cannot start npx; check the configured runner and interpreter")
		return 126
	}
	err = cmd.Wait()
	zone, zoneErr := systemZone()
	if zoneErr != nil || runhistory.Append(r.r.Data+"/audit/host-allow-log.jsonl", "execution", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), p.name, want.detail, "npx"}) != nil {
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
