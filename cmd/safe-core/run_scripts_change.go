package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runprobe"
	"github.com/superbiche/safe/internal/runstore"
)

func changeScripts(r roots.Roots, verb string, args []string, stdin io.Reader, stderr io.Writer, timeout time.Duration) int {
	file := r.Config + "/run/scripts-allow.json"
	if verb == "remove" {
		return writeScripts(file, args[0], nil, stderr)
	}
	if !operatorTerminal(stdin, os.Getenv) {
		fmt.Fprintln(stderr, runError+"BLOCKED: scripts-allow add requires an interactive operator terminal")
		fmt.Fprintln(stderr, runError+"  ask the operator to run: safe run scripts-allow add "+args[0])
		fmt.Fprintln(stderr, runError+"  agent contract: safe explain")
		return 102
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(stderr, runError+"cannot open the operator terminal for script review")
		return 102
	}
	defer tty.Close()
	display := stderr
	if !terminalFile(stderr) {
		display = io.MultiWriter(tty, stderr)
	}
	return reviewScripts(r, args, tty, display, timeout, runprobe.GrantAudit, runprobe.ScriptDocument)
}

func publicGrant(config, ecosystem, name string) bool {
	return grantLane(config, ecosystem, name) == "none"
}

func grantLane(config, ecosystem, name string) string {
	// Don't clean a symlink/.. component of the recorded root.
	policy, state := config+"/private-registries.json", config+"/private-follow-state.json"
	for _, path := range []string{policy, state} {
		if info, err := os.Stat(path); err == nil {
			if !info.Mode().IsRegular() {
				return "invalid"
			}
		} else if _, e := os.Lstat(path); !os.IsNotExist(err) || !os.IsNotExist(e) {
			return "invalid"
		}
	}
	local, err := privtrust.LoadPolicy(policy)
	if err != nil {
		return "invalid"
	}
	followed, err := privtrust.LoadFollowState(state)
	if err != nil {
		return "invalid"
	}
	// Unlike privtrust.Load, never turn an unreadable signer list into
	// an empty one. Use the runner's exact-key, single-document reader.
	cfg, err := runconfig.Read(config + "/config.json")
	if err != nil {
		return "invalid"
	}
	signers, err := cfg.FollowSigners()
	if err != nil {
		return "invalid"
	}
	return privtrust.Build(local, followed, signers).Match(ecosystem, name).Lane
}

func reviewScripts(r roots.Roots, args []string, tty io.Reader, display io.Writer, timeout time.Duration,
	audit func(roots.Roots, string, time.Duration) (string, int), fetch func(roots.Roots, string, string) ([]byte, error)) int {
	fail := func(message string) int { fmt.Fprintln(display, runError+message); return 1 }
	say := func(message string) bool {
		n, err := io.WriteString(display, message)
		return err == nil && n == len(message)
	}
	confirm := func(question string) bool {
		if !say(question) {
			return false
		}
		answer, ok := gateReply(tty)
		return ok && (answer == "y" || answer == "Y")
	}
	spec := args[0]
	eco := "npm"
	for opts := args[1:]; len(opts) > 0; {
		flag := opts[0]
		opts = opts[1:]
		switch {
		case flag == "--ecosystem":
			if len(opts) == 0 {
				return fail("--ecosystem requires a value")
			}
			eco, opts = opts[0], opts[1:]
		case strings.HasPrefix(flag, "--ecosystem="):
			eco = strings.TrimPrefix(flag, "--ecosystem=")
		default:
			return fail("unknown flag: " + flag)
		}
	}
	if eco != "npm" {
		return fail("scripts-allow supports only --ecosystem npm (npm 12 allow-scripts)")
	}
	name, version := runstore.ScriptIdentity(spec)
	if name == "" {
		return fail("REJECTED: invalid package name: " + spec)
	}
	if version == "" {
		return fail("scripts-allow requires an exact version (got '" + spec + "'); never names, ranges, or tags")
	}
	config := r.Config + "/run"
	spec = name + "@" + version
	const private = " is private or could not be checked against private-registry trust; not granted"
	if !publicGrant(config, "npm", name) {
		return fail(name + private)
	}
	status, code := audit(r, spec, timeout)
	warning, ask := grantPreflight("grant scripts for", "npm", spec, status, code)
	if warning != "" && !say(warning) {
		return 102
	}
	if ask && !confirm(runWarning+"grant scripts for anyway? [y/N] ") {
		return fail("aborted")
	}
	// The audit and extra confirmation may have outlasted a policy change.
	if !publicGrant(config, "npm", name) {
		return fail(name + private)
	}
	raw, err := fetch(r, name, version)
	const unseen = " — refusing a sight-unseen grant; retry when registry.npmjs.org is reachable"
	if err != nil {
		return fail("could not fetch the script list for " + spec + unseen)
	}
	grant, preview, err := runstore.RegistryScripts(raw, name, version)
	if errors.Is(err, runstore.ErrIntegrity) {
		return fail("could not fetch registry integrity for " + spec + " — refusing a grant not bound to the reviewed artifact")
	}
	if err != nil {
		return fail("invalid registry script list for " + spec + unseen)
	}
	if preview == "" {
		preview = runWarning + spec + " declares no install-time lifecycle scripts at the registry\n" + runWarning + "  (a grant is harmless but only transitive-dependency scripts could ever match it)\n"
	} else {
		preview = "\ninstall-time lifecycle scripts of " + spec + ":\n" + preview + "\n"
	}
	if !confirm(preview + "Authorize these install scripts to run on the host? [y/N] ") {
		return fail("scripts-allow add cancelled")
	}
	if !publicGrant(config, "npm", name) {
		return fail(name + private)
	}
	return writeScripts(config+"/scripts-allow.json", name, grant, display)
}

func grantPreflight(action, ecosystem, spec, status string, code int) (string, bool) {
	switch {
	case code == 20:
		return runWarning + "safe audit reported BLOCK for " + spec + " before " + action + "\n" + runWarning + "  inspect: safe audit package-audit " + spec + " --ecosystem " + ecosystem + "\n", true
	case code == 10 && status == "keep":
		return runWarning + "safe audit flagged " + spec + " for review before " + action + "\n", true
	case code == 10 && status == "inconclusive":
		return runWarning + "audit preflight inconclusive before " + action + " " + spec + " (unconfirmed WARN)\n", true
	case code == 10:
		return runWarning + "audit infrastructure degraded before " + action + " " + spec + "; continuing\n", false
	case code == 0 && status == "removable":
		return "", false
	case code == 0:
		return runWarning + "audit preflight inconclusive before " + action + " " + spec + " (no corroborating GO); continuing\n", false
	case status == "missing":
		return runWarning + "audit preflight unavailable (safe-audit not found) before " + action + " " + spec + "\n", false
	default:
		return fmt.Sprintf("%saudit preflight inconclusive before %s %s (exit %d); continuing\n", runWarning, action, spec, code), false
	}
}

// Only the terminal review can supply a grant. No command accepts a
// prebuilt authorization, script body or registry hash from its caller.
func writeScripts(file, name string, grant *runstore.ScriptGrant, stderr io.Writer) int {
	if grant == nil {
		if _, err := os.Lstat(file); os.IsNotExist(err) {
			fmt.Fprintln(stderr, runInfo+"scripts-allow is empty; nothing to remove")
			return 0
		}
	}
	var edit runstore.Edit
	err := jsonfile.EditSnapshot(file, func(snapshot []byte) (any, error) {
		if grant != nil {
			zone, err := systemZone()
			if err != nil {
				return nil, err
			}
			grant.Added = time.Now().In(zone).Format(time.DateOnly)
		}
		var err error
		edit, err = runstore.PrepareScripts(snapshot, name, grant)
		return edit.Document, err
	})
	switch {
	case errors.Is(err, jsonfile.ErrBusy):
		fmt.Fprintf(stderr, runError+"cannot lock %s; retry\n", file)
		return 1
	case errors.Is(err, runstore.ErrScriptName):
		fmt.Fprintln(stderr, runError+"REJECTED: invalid package name: "+name)
		return 1
	case err != nil:
		fmt.Fprintf(stderr, runError+"cannot update scripts-allow; check %s and retry with matching safe-run and safe-core\n", file)
		return 1
	case grant == nil:
		fmt.Fprintln(stderr, runInfo+"removed scripts grant for "+edit.Key)
	default:
		spec := name + "@" + grant.Version
		fmt.Fprintln(stderr, runInfo+"granted install scripts for "+spec)
		fmt.Fprintln(stderr, runInfo+"runs via: npm i -g "+spec+" in a gated shell (npm >= 12; strict allow-scripts)")
	}
	return 0
}
