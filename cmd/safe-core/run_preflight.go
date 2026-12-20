package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runhistory"
	"github.com/superbiche/safe/internal/runprobe"
)

type sandboxEntry struct {
	sandboxPackage
	known, yes, force bool
	timeout           time.Duration
}

func parseSandboxEntry(args []string) (sandboxEntry, bool) {
	var e sandboxEntry
	if len(args) < 4 || (args[0] != "known" && args[0] != "unknown") ||
		(args[1] != "0" && args[1] != "1") || (args[2] != "0" && args[2] != "1") {
		return e, false
	}
	seconds, err := strconv.ParseUint(args[3], 10, 32)
	if err != nil || seconds < 90 || seconds > 99999 {
		return e, false
	}
	p, ok := sandboxRequest(args[4:])
	return sandboxEntry{p, args[0] == "known", args[1] == "1", args[2] == "1", time.Duration(seconds) * time.Second}, ok
}

// The decision frame is not authority to remember a name. Only a fresh
// operator decision can add one. A known request can only refresh a row.
func runPackage(r roots.Roots, args []string, stdin io.Reader, out, stderr io.Writer) int {
	e, ok := parseSandboxEntry(args)
	if !ok {
		return 2
	}
	once := false
	if e.known {
		if rc := e.recordUse(r, false, stderr); rc != 0 {
			return rc
		}
		fmt.Fprintf(stderr, runInfo+"sandbox-known: running %s@%s in Podman\n", e.name, e.version)
	} else {
		if !operatorTerminal(stdin, os.Getenv) || !terminalFile(out) {
			fmt.Fprintf(stderr, runError+"BLOCKED: %s@%s is unknown and invocation is non-interactive; retry at an operator terminal\n", e.name, e.version)
			return 102
		}
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			fmt.Fprintln(stderr, runError+"cannot open the operator terminal for sandbox approval")
			return 102
		}
		display := stderr
		if !terminalFile(stderr) {
			display = io.MultiWriter(tty, stderr)
		}
		var rc int
		once, rc = e.review(r, tty, display, runprobe.SandboxAudit)
		tty.Close()
		if rc != 0 {
			return rc
		}
		fmt.Fprintf(stderr, runInfo+"sandboxing %s@%s\n", e.name, e.version)
	}
	return launchPackage(r, e.sandboxPackage, once, stdin, out, stderr)
}

func (e sandboxEntry) recordUse(r roots.Roots, remember bool, display io.Writer) int {
	dir := r.Config + "/run"
	file := dir + "/sandbox-known.json"
	// Do not create a lock for a missing store under --no-init.
	if info, err := os.Stat(file); err == nil && info.Mode().IsRegular() {
		err = jsonfile.EditSnapshot(file, func(raw []byte) (any, error) {
			if !sandboxPolicyAllows(dir, e.sandboxPackage) {
				return nil, os.ErrPermission
			}
			zone, err := systemZone()
			if err != nil {
				return nil, err
			}
			return runconfig.SandboxUseSnapshot(raw, e.name, e.version, time.Now().In(zone).Format(time.DateOnly), remember)
		})
		if err == nil {
			return 0
		}
	}
	fmt.Fprintln(display, runError+"BLOCKED — cannot use sandbox-known; check "+file+" and the current package policy before retrying; details: safe explain")
	return 100
}

type sandboxProbe func(roots.Roots, string, string, time.Duration) (string, int)

// review returns once=true only for consent that does not require membership.
// The launcher checks membership again for both remembered and refreshed runs.
func (e sandboxEntry) review(r roots.Roots, tty io.ReadWriter, display io.Writer, probe sandboxProbe) (once bool, rc int) {
	if !sandboxEligible(r.Config+"/run", e.sandboxPackage, true) {
		fmt.Fprintln(display, runError+"BLOCKED — sandbox eligibility changed; check the runner stores and retry")
		return false, 100
	}
	spec := e.name + "@" + e.version
	if _, err := fmt.Fprintln(display, runInfo+"auditing "+spec+" before sandboxing…"); err != nil {
		return false, 1
	}
	status, code := probe(r, spec, e.flags.Kind, e.timeout)
	event, extra, message := e.preflightResult(status, code)
	if message != "" {
		if _, err := fmt.Fprint(display, message); err != nil {
			return false, 1
		}
	}
	if !e.logDecision(r, "PREFLIGHT", event, extra, display) {
		if event == "BLOCK" {
			return false, 104
		}
		return false, 1
	}
	if event == "BLOCK" {
		return false, 104
	}
	remember := e.yes
	if !e.yes {
		if _, err := fmt.Fprintln(display, runWarning+spec+" is not in any list."); err != nil {
			return false, 1
		}
		if _, err := io.WriteString(tty, "  Run in Podman sandbox? [y]es / [a]lways / [N]o: "); err != nil {
			return false, 1
		}
		answer, complete := gateReply(tty)
		if !complete {
			answer = ""
		}
		switch answer {
		case "y", "Y", "yes":
		case "a", "A", "always":
			remember = true
		default:
			e.logDecision(r, "UNKNOWN", "USER_DECLINED", "", display)
			fmt.Fprintln(display, runError+"declined")
			return false, 1
		}
	}
	if !remember {
		return true, 0
	}
	if event == "BLOCK_FORCED" {
		fmt.Fprintln(display, runInfo+"not persisting sandbox-known: this run overrode an audit BLOCK (--force)")
		return true, 0
	}
	if rc := e.recordUse(r, true, display); rc != 0 {
		return false, rc
	}
	if !e.yes {
		fmt.Fprintln(display, runInfo+"added "+e.name+" to sandbox-known")
	}
	return false, 0
}

func (e sandboxEntry) logDecision(r roots.Roots, tier, event, extra string, display io.Writer) bool {
	zone, err := systemZone()
	if err == nil {
		err = runhistory.Append(r.Data+"/run/audit.log", "audit", []string{time.Now().In(zone).Format("2006-01-02T15:04:05-07:00"), e.label, e.name + "@" + e.version, tier, "interactive", event, extra})
	}
	if err != nil {
		fmt.Fprintln(display, runError+"cannot append runner audit log; check the log and retry")
	}
	return err == nil
}

// Exit 20 is authoritative even when the JSON was lost. Never copy a raw
// auditor response into the terminal or the log.
func (e sandboxEntry) preflightResult(status string, code int) (event, extra, message string) {
	spec := e.name + "@" + e.version
	switch code {
	case 20:
		extra = "verdict=none"
		if status == "review-urgent" {
			extra = "verdict=BLOCK"
		}
		if e.force {
			return "BLOCK_FORCED", extra, runWarning + "safe audit reported BLOCK for " + spec + " — overridden by --force; running in the sandbox only (never on host)\n"
		}
		eco := "npm"
		if e.flags.Kind == "uv" || e.flags.Kind == "pipx" {
			eco = "python"
		}
		return "BLOCK", extra, runError + "BLOCKED: " + spec + " — safe audit reported BLOCK\n" +
			runError + "  to inspect: safe audit package-audit " + spec + " --ecosystem " + eco + "\n" +
			runError + "  to override (operator TTY, runs in sandbox only): safe run --force " + spec + "\n" +
			runError + "  agent contract: safe explain\n"
	case 10:
		if status == "keep" {
			return "WARN", "", runWarning + "safe audit flagged " + spec + " for review; continuing into the sandbox\n"
		}
		return "INCONCLUSIVE", "cause=infra_or_unreadable", runWarning + "audit infrastructure degraded for " + spec + "; continuing with sandbox policy\n"
	case 0:
		if status == "removable" {
			return "GO", "", ""
		}
		return "INCONCLUSIVE", "rc=0", runWarning + "audit preflight inconclusive for " + spec + "; continuing with sandbox policy\n"
	default:
		if status == "missing" {
			return "UNAVAILABLE", "reason=no_safe_audit", runWarning + "audit preflight unavailable (safe-audit not found); continuing with sandbox policy\n"
		}
		return "INCONCLUSIVE", fmt.Sprintf("rc=%d", code), fmt.Sprintf("%saudit preflight unavailable or inconclusive (%s, exit %d); continuing with sandbox policy\n", runWarning, spec, code)
	}
}
