package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/runcli"
)

// packageRun runs one package: through the gate when it names a gated tool,
// from the project when it is installed there, on the host when the operator
// pinned it, else in the sandbox.
func (r *runner) packageRun() int {
	p, h := r.plan, r.h
	o := p.Runner
	word := r.words[p.Flags]
	args := append([]string(nil), r.words[p.Flags+1:]...)
	// The first separator after the package belongs to the runner.
	if o.Separator > 0 {
		args = append(args[:o.Separator-1], args[o.Separator:]...)
	}
	switch p.Target {
	case "path":
		return r.refuse("path", word)
	case "gate":
		return r.launch(append([]string{"gate", word, p.Kind, bit(o.Explicit)}, args...))
	}
	proxy := o.Proxy
	if proxy && !o.Network {
		fmt.Fprintln(h.Stderr, disabledProxyWarning)
		proxy = false
	}
	spec := runcli.ParseSpec(p.Kind, word)
	if spec.Role == "invalid-spec" {
		return r.refuse("invalid-spec", word)
	}
	version := "latest"
	if len(spec.RawName) < len(word) {
		version = spec.Version
	}
	if spec.Role == "invalid-name" {
		return r.refuse("invalid-name", invalidName(p.Kind, spec.RawName), version, callerInfo())
	}
	req := packageRequest{kind: p.Kind, name: spec.Name, version: version, explicit: spec.Role == "explicit", noInstall: o.NoInstall}
	route := req.decide(r.config())
	switch route.tier {
	case "block-error":
		return r.refuse(route.tier, req.name)
	case "cwd-error", "host-error", "known-error":
		return r.refuse(route.tier)
	case "blocked", "no-install":
		return r.refuse(route.tier, req.name, version)
	case "mismatch":
		return r.refuse(route.tier, req.name, version, route.detail)
	case "local", "host":
		return r.launch(append([]string{route.tier, route.detail, p.Kind, req.name, version, bit(req.explicit), bit(req.noInstall)}, args...))
	}
	if route.skippedPin {
		label := runnerLabel(p.Kind)
		if !launchAudit(r.r, h.Stderr, label, req.name+"@"+version, "INFO", r.context(), "HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS", "runner="+label) {
			return 1
		}
		fmt.Fprintf(h.Stderr, runInfo+"host-allow ignored for %s (no --ignore-scripts equivalent); using sandbox\n", label)
	}
	if route.tier == "unknown" && !(r.interactive() && h.OperatorTerminal()) {
		return r.refuse("unknown", req.name, version, callerInfo())
	}
	timeout := strconv.Itoa(h.Deadline("SAFE_RUN_PREFLIGHT_TIMEOUT"))
	sandbox := []string{route.tier, bit(o.Yes), bit(o.Force), timeout, p.Kind, o.Node, o.Python,
		bit(o.Write), bit(o.Network), bit(o.Secrets), bit(proxy), req.name, version}
	return runPackage(r.r, append(sandbox, args...), h.Stdin, h.Stdout, h.Stderr)
}

// launch hands the command to the launcher, which decides again and then
// replaces this process. The delegate gets the caller's environment as it
// came, with its PATH.
func (r *runner) launch(args []string) int {
	env := r.h.Caller.ForDelegate()
	if _, ok := r.h.Caller.Lookup("PATH"); !ok {
		env = append(env, "PATH=")
	}
	return launchWithEnvironment(args, r.h.Stdin, r.h.Stdout, r.h.Stderr, func() ([]string, error) { return env, nil })
}

// invalidName is the refused name as the audit log records it: trimmed, and
// lower case for npm and bun.
func invalidName(kind, raw string) string {
	name := strings.Trim(raw, " \t\r\n\v\f")
	if kind == "npm" || kind == "bun" {
		name = strings.ToLower(name)
	}
	return name
}

func bit(on bool) string {
	if on {
		return "1"
	}
	return "0"
}
