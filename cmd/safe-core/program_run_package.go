package main

import (
	"fmt"
	"strings"

	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/runcli"
)

// packageRun runs one package: through the gate when it names a gated tool,
// from the project when it is installed there, on the host when the operator
// pinned it, else in the sandbox.
func (r *runner) packageRun() int {
	p := r.plan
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
		return r.launchGate(word, o.Explicit, args)
	}
	proxy := o.Proxy
	if proxy && !o.Network {
		fmt.Fprintln(r.stderr, disabledProxyWarning)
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
	case "local":
		return r.launchLocal(req, route, args)
	case "host":
		return r.launchHost(req, route, args)
	}
	if route.skippedPin {
		label := runnerLabel(p.Kind)
		if !launchAudit(r.r, r.stderr, label, req.name+"@"+version, "INFO", r.context(), "HOST_ALLOW_SKIPPED_NO_IGNORE_SCRIPTS", "runner="+label) {
			return 1
		}
		fmt.Fprintf(r.stderr, runInfo+"host-allow ignored for %s (no --ignore-scripts equivalent); using sandbox\n", label)
	}
	if route.tier == "unknown" && !(r.interactive() && r.h.OperatorTerminal()) {
		return r.refuse("unknown", req.name, version, callerInfo())
	}
	if spec.Role == "explicit" && version == "latest" {
		eco, pinSep := "npm", "@"
		if p.Kind == "uv" || p.Kind == "pipx" {
			eco, pinSep = "python", "=="
		}
		out := gate.TranslateLatestStandalone(r.r, r.h.Caller, r.stderr, gate.LatestRequest{
			Ecosystem: eco,
			Name:      req.name,
			OrigSpec:  word,
			Command:   runnerLabel(p.Kind),
			PinSep:    pinSep,
		})
		if out.Code != 0 {
			return out.Code
		}
		if out.Translated {
			version = out.Version
		}
	}
	entry := sandboxEntry{
		sandboxPackage: sandboxPackage{
			flags:   runcli.Sandbox{Kind: p.Kind, Node: o.Node, Python: o.Python, Write: o.Write, Network: o.Network, Proxy: proxy},
			secrets: o.Secrets, label: runnerLabel(p.Kind), name: req.name, version: version, args: args,
		},
		known: route.tier == "known", yes: o.Yes, force: o.Force,
		timeout: r.timeout("SAFE_RUN_PREFLIGHT_TIMEOUT"),
	}
	return entry.run(r.r, r.stdin, r.stdout, r.stderr)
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
