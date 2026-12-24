package dispatch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane/npm"
	"github.com/superbiche/safe/internal/wrapper"
)

// print writes the report for a reader. A value that comes from outside safe
// and can hold any character goes through shown or printable.
func (r *doctorReport) print(out io.Writer) {
	say := func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) }
	list := func(names []string) string { return printable(strings.Join(names, ", ")) }

	say("safe %s\ncommand: safe doctor\n\nroots:", r.Version)
	roots := r.Roots
	say("  %s", roots.origin())
	say("  home %s; config %s; data %s; bin %s; completions %s; cache %s; zshrc %s", roots.Home, roots.Config, roots.Data, roots.Bin, roots.Completions, roots.Cache, roots.Zshrc)
	say("  socket cache: %s (%s)", roots.SocketCache.Dir, roots.SocketCache.Origin)
	say("  %s", roots.defaults())
	if len(r.Ignored) > 0 {
		say("  ignored, set in the environment: %s", list(r.Ignored))
	}

	env := &r.Environment
	say("\nenvironment:\n  safe takes from the environment only: %s", list(env.List))
	if len(env.Set) > 0 {
		say("  set in this session: %s", list(env.Set))
	} else {
		say("  none of them is set in this session")
	}
	if names := env.Unheld.Loader; len(names) > 0 {
		say("  NOT HELD, set in this session (acts before any program of safe runs): %s", list(names))
	}
	if names := env.Unheld.Functions; len(names) > 0 {
		say("  NOT HELD, exported shell functions in this session (a shell started by one of the tools of safe imports them): %s", list(names))
	}
	printTrust(env.Unheld.Trust, say)

	say("\npaths:\n  safe: %s\n  safe run binary: %s\n  safe audit binary: %s", r.Paths.Safe.Resolved, r.Paths.Run.Resolved, r.Paths.Audit.Resolved)
	switch core := r.Dependencies.Core.Core; {
	case !core.Present:
		say("  safe core: MISSING — rerun install.sh")
	case env.Core.Matches:
		say("  safe core: ready (%s)", core.Version)
	default:
		say("  safe core: DRIFT — %s", *env.Core.Warning)
	}

	r.tools.print(say)

	say("\ndispatch:\n  audit version parity: %s\n  run version parity: %s", parity(r.Dispatch.Audit).word(), parity(r.Dispatch.Run).word())
	r.printFeatures(say)

	say("\nsocket wiring (install gate scoring):\n  policy: %s", map[string]string{
		"always": "always (install.socket.mode): every gated install reads Socket",
		"never":  "never (install.socket.mode): no gated install reads Socket",
		"auto":   "auto (install.socket.mode): a gated install reads Socket for a fresh release, after your consent",
	}[env.Socket.Mode])
	if env.Socket.CLI {
		say("  cli: %s", env.Socket.Path)
	} else {
		say("  cli: MISSING — install socket CLI")
	}
	switch {
	case env.Socket.Mapping:
		say("  token: vault mapping")
	case env.Socket.TokenSet:
		say("  token: MISSING — a token in the environment is ignored (socket login or the bw-env socket mapping)")
	default:
		say("  token: MISSING — socket login or add bw-env socket mapping")
	}

	say("\nfetch-and-execute runners (what this PATH resolves):")
	for _, name := range wrapper.Runners {
		say("  %s: %s", name, env.Wrappers.Runners[name].words())
	}
	say("  pnpx, bun x: gate wrappers, see install_wrappers.gate_wrappers")
	if bound, unbound := env.Wrappers.ShimsBound, env.Wrappers.ShimsUnbound; unbound > 0 {
		say("\nmise shims: %d bound to the gate wrapper, %d unbound or broken — tools reached through unbound shims can bypass the gate.", bound, unbound)
		say("  repair: rerun ./install.sh --wrappers from the Safe checkout with your usual installation options.")
	} else if bound > 0 {
		say("\nmise shims: %d bound to the gate wrapper (expected)", bound)
	}

	say("\nmissing prerequisites:")
	missing := slices.Clone(r.Features.Sandbox.Missing)
	for _, name := range r.Features.lockfiles.Unsupported {
		missing = append(missing, "osv-scanner extractor for "+name+" (repos using it lose their OSV tier)")
	}
	for _, name := range r.Features.lockfiles.Unknown {
		missing = append(missing, "osv-scanner probe for "+name+" was inconclusive (coverage unverified)")
	}
	slices.Sort(missing)
	for _, line := range slices.Compact(missing) {
		say("  %s", printable(line))
	}
	if len(missing) == 0 {
		say("  none")
	}
}

func printTrust(t npm.ManagerTrust, say func(string, ...any)) {
	const after = "and that configuration runs when any tool behind a shim is used, before safe is asked anything"
	if t.Manager == "absent" {
		return
	}
	if !t.Read {
		at := ""
		if t.Path != nil {
			at = " at " + shown(*t.Path)
		}
		say("  NOT READ, the trust settings of the version manager (mise%s): %s; safe cannot say whether it runs a project's configuration nobody decided to trust", at, printable(*t.Reason))
		return
	}
	if *t.Yes {
		from := "its settings"
		if t.YesFrom != nil && *t.YesFrom == "MISE_YES" {
			from = "MISE_YES in this session"
		}
		say("  NOT HELD, the version manager (mise) answers yes to its own questions (%s): it trusts any project's configuration without asking, %s", from, after)
	}
	if len(t.Trusted) == 0 {
		return
	}
	var paths []string
	for _, trusted := range t.Trusted[:min(16, len(t.Trusted))] {
		paths = append(paths, shown(trusted.Path))
	}
	line := strings.Join(paths, ", ")
	if more := len(t.Trusted) - len(paths); more > 0 {
		line += fmt.Sprintf(" and %d more (safe doctor --json lists them)", more)
	}
	from := "its settings"
	if t.Trusted[0].From == "MISE_TRUSTED_CONFIG_PATHS" {
		from = "MISE_TRUSTED_CONFIG_PATHS in this session"
	}
	say("  NOT HELD, the version manager (mise) trusts every configuration file under: %s (%s): a project's configuration there runs when any tool behind a shim is used, before safe is asked anything", line, from)
}

// print is one row per tool, with what a missing one needs.
func (t toolsReport) print(say func(string, ...any)) {
	system := "?"
	if t.SystemPath != nil {
		system = *t.SystemPath
	}
	say("\ntools (plain tools: only %s; delegates: the caller's PATH; scanners: the tool cache, then the probe directories):", system)
	for _, tool := range t.Tools {
		var state string
		switch {
		case tool.Present && tool.Path != nil:
			state = *tool.Path
		case slices.Contains(t.Unread, tool.Name):
			state = "NOT CLASSIFIED (candidate could not be read to check for safe's wrapper marker)"
		default:
			state = "MISSING (package: " + tool.Package
			if tool.PackageDebian != tool.Package {
				state += ", Debian: " + tool.PackageDebian
			}
			state += ")"
		}
		say("  %-18.18s%-9.9s%s", tool.Name, tool.Class, state)
	}
	if len(t.Unrecorded) > 0 {
		say("  on the caller's PATH and NOT found by a scan: %s — install them where `safe audit setup` looks and run it", strings.Join(t.Unrecorded, " "))
	}
}

func (r *doctorReport) printFeatures(say func(string, ...any)) {
	f := &r.Features
	say("\nfeature readiness:\n  safe audit capabilities: %s", pick(f.Capabilities.Available, "available", "unavailable"))
	caveat := ""
	if f.Sandbox.Ready && r.Dependencies.Sandbox.Podman.Probed != nil {
		caveat = " (podman present but unprobed: this doctor runs no-new-privs — sandboxed execs fail from THIS process, unaffected outside it)"
	}
	say("  safe run sandbox: %s%s", pick(f.Sandbox.Ready, "ready", "not ready"), caveat)

	npm := ""
	if f.Readiness.NpmVersion != nil && *f.Readiness.NpmVersion != "" {
		npm = " (npm " + printable(*f.Readiness.NpmVersion) + ")"
	}
	switch {
	case f.Lane == "off":
		say("  npm project lane: off, by the operator's configuration (install.project_lane is false): npm project commands take today's gate and the closure is not judged")
	case f.Readiness.State == "ready":
		say("  npm project lane: on, ready%s (the gate of npm project commands)", npm)
	default:
		say("  npm project lane: on, NOT READY for this machine%s", npm)
		for _, cause := range f.Readiness.Causes {
			say("    - %s [%s] — remedy: %s", printable(cause.Detail), cause.Code, printable(cause.Remedy))
		}
		say(`    other ways out are described in docs/configuration.md ("The npm project lane: where each refusal leaves the operator")`)
	}

	var formats []string
	switch support := f.lockfiles; {
	case support.Scanner == nil:
		formats = []string{"osv-scanner unavailable"}
	case support.OK:
		formats = []string{fmt.Sprintf("all %d readable", len(support.Formats))}
	default:
		if len(support.Unsupported) > 0 {
			formats = append(formats, "UNREADABLE — "+strings.Join(support.Unsupported, ", ")+" (the scanner dropped these extractors; those repos lose their OSV tier)")
		}
		if len(support.Unknown) > 0 {
			note := ""
			if support.Note != "" {
				note = " — " + support.Note
			}
			formats = append(formats, "INCONCLUSIVE — "+strings.Join(support.Unknown, ", ")+" (the probe could not tell; treat coverage as unverified"+note+")")
		}
	}
	say("  osv lockfile formats: %s", printable(strings.Join(formats, "; ")))

	// Each of these is needed only where that ecosystem is audited, so an
	// absent one is told and is not a missing prerequisite.
	say("\necosystem auditors (present only matters when auditing that ecosystem):")
	for _, row := range []struct {
		label, repos, tier string
		presence
	}{
		{"govulncheck (Go):", "Go", "govulncheck", f.Auditors.Govulncheck},
		{"pip-audit (Python):", "Python", "pip-audit", f.Auditors.PipAudit},
		{"cargo-audit (Rust):", "Rust", "cargo-audit", f.Auditors.CargoAudit},
		{"composer (PHP):", "PHP", "composer-audit", f.Auditors.Composer},
	} {
		say("  %-19s %s", row.label, pick(row.Present, "present", fmt.Sprintf("absent — %s repos lose their %s tier (repo-audit still WARNs and says so)", row.repos, row.tier)))
	}
}

func (p parity) word() string {
	switch {
	case !p.Supported:
		return "unavailable"
	case p.OK:
		return "ok"
	}
	return "mismatch"
}

func (r runnerReport) words() string {
	at := "?"
	if r.Resolved != nil {
		at = printable(*r.Resolved)
	}
	switch r.State {
	case "gated":
		return "gated (safe-run)"
	case "gated-via-mise":
		return "gated (mise shim routed to safe-run)"
	case "missing":
		return "NOT ON PATH — rerun install.sh"
	case "unreadable":
		return "UNCLASSIFIED — resolves to " + at + "; could not read the wrapper to check its marker"
	}
	return "UNGATED — resolves to " + at + "; fetch-and-execute with no audit (rerun install.sh)"
}

func pick(is bool, yes, no string) string {
	if is {
		return yes
	}
	return no
}

// shown is a path as a JSON string in which every character that acts on a
// terminal or hides is an escape: nothing is removed, and nothing acts.
func shown(path string) string {
	var quoted bytes.Buffer
	encoder := json.NewEncoder(&quoted)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(path) != nil {
		return "?"
	}
	var b strings.Builder
	for _, c := range strings.TrimSuffix(quoted.String(), "\n") {
		if c >= 0x7f && c < 0xa0 || c >= 0x200b && c <= 0x200f || c >= 0x2028 && c <= 0x202e || c >= 0x2060 && c <= 0x206f || c == 0xfeff || c == 0x61c {
			fmt.Fprintf(&b, "\\u%04x", c)
		} else {
			b.WriteRune(c)
		}
	}
	return b.String()
}
