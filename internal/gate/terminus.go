package gate

import (
	"context"
	"os"
	"strings"

	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/laneredact"
)

// AuditorMissing reports that there is no auditor beside this program, and
// the status that follows: 0 to go on without one. An installation of the
// wrappers alone has none by the operator's choice, and one line says so. One
// that records the auditor is broken: the operator decides each time.
func (g *Gate) AuditorMissing() (missing bool, code int) {
	if host.Executable(g.Host.Dir + "/safe-audit") {
		return false, 0
	}
	if g.Session.missingSaid {
		return true, 0
	}
	if why := g.brokenInstallation(); why != "" {
		reply := No
		if g.Host.OperatorTerminal() {
			g.Host.Printf("safe: BROKEN INSTALLATION — %s: this command would not be audited.\n", why)
			reply = g.Ask("safe: continue WITHOUT the audit, this once? (re-run install.sh to repair) [y/N] ")
		}
		if reply != Yes {
			return true, g.refuse(host.Operator, "safe: BLOCKED — %s: an operator confirms at their terminal, or re-runs install.sh; details: safe explain", why)
		}
	}
	g.errorf("safe audit not installed, skipping pre-install check")
	g.Session.missingSaid = true
	return true, 0
}

// brokenInstallation says why a missing auditor is a fault, or nothing. The
// installer writes what it installed in safe-components.
func (g *Gate) brokenInstallation() string {
	path := g.Host.Dir + "/safe-components"
	info, err := os.Lstat(path)
	if err != nil && !g.installed() {
		// A checkout under development has no such record.
		return ""
	}
	raw, readErr := os.ReadFile(path)
	unreadable := "the auditor is missing beside the dispatcher and the components record " + path + " cannot be read"
	if err != nil || !info.Mode().IsRegular() || readErr != nil {
		return unreadable
	}
	schema, components := "", ""
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "schema="); ok {
			schema = value
		} else if value, ok := strings.CutPrefix(line, "components="); ok {
			components = value
		}
	}
	if schema != "1" || strings.Trim(components, "abcdefghijklmnopqrstuvwxyz,") != "" {
		return unreadable
	}
	if strings.Contains(","+components+",", ",audit,") {
		return "the installation records the auditor and it is missing beside the dispatcher"
	}
	return ""
}

// installed reports whether the roots come from the record of an installation.
func (g *Gate) installed() bool { return g.Host.Roots.Source == "record" }

// BlockTerminus ends a command whose artifact is blocked, unless the operator
// types its exact name and version. code is the auditor's outcome (17: an
// override recorded on this machine covers it) and label what was to happen:
// "npm install".
func (g *Gate) BlockTerminus(code int, spec, ecosystem, label string, result *AuditResult) int {
	operator := g.Host.OperatorTerminal()
	if code == RecordedBlock {
		if !operator {
			g.Log(ecosystem, spec, "REFUSED_RECORDED_BLOCK_OVERRIDE_NONTTY", "")
			return g.refuse(host.Operator, "safe: BLOCKED %s of %s — the BLOCK is covered by an operator override recorded on this host, which an operator confirms at an interactive terminal; hand over the complete command with exact pinned versions; details: safe explain", label, spec)
		}
		switch g.Ask("safe: %s is BLOCKED by critical advisories that the operator override recorded on this host accepts.\nsafe: install now? [y/N] ", spec) {
		case Yes:
			g.Log(ecosystem, spec, "RECORDED_BLOCK_OVERRIDE_TTY", "")
			g.MarkInstalled(spec, ecosystem, result, "RECORDED_BLOCK_OVERRIDE_TTY")
			return 0
		case Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		}
		g.Log(ecosystem, spec, "REFUSED_RECORDED_BLOCK_OVERRIDE_DECLINED", "")
		return g.refuse(host.Policy, "safe: BLOCKED %s of %s — recorded BLOCK override and you declined; details: safe explain", label, spec)
	}
	overridable := false
	switch result.Block.Class {
	case "advisory", "malware", "blocklist", "private":
		overridable = result.Target() != ""
	}
	if !operator || !overridable {
		g.Log(ecosystem, spec, "REFUSED_BLOCK", "")
		return g.refuse(host.Blocked, "safe: BLOCKED %s of %s — safe audit verdict BLOCK; operator review required: safe audit package-audit %s --ecosystem %s --json; details: safe explain", label, spec, spec, ecosystem)
	}
	switch g.ConfirmBlock(ecosystem, result.Document) {
	case Yes:
		g.Log(ecosystem, spec, "BLOCK_TTY_OVERRIDE", "")
		if result.Block.Class == "advisory" {
			g.MarkInstalled(spec, ecosystem, result, "BLOCK_TTY_OVERRIDE")
		}
		g.errorf("safe: installing %s despite the BLOCK by your override.", spec)
		return 0
	case Grant:
		g.Log(ecosystem, spec, "BLOCK_TTY_OVERRIDE_RECORD", "")
		g.GrantBlock(result.Target(), ecosystem)
		return 0
	case Unanswered:
		return g.Unanswered(spec, ecosystem, label)
	}
	g.Log(ecosystem, spec, "REFUSED_BLOCK_DECLINED", "")
	return g.refuse(host.Policy, "safe: BLOCKED %s of %s — safe audit verdict BLOCK and no override was typed; details: safe explain", label, spec)
}

// PrivateTerminus ends the check of a package of a registry the operator
// registered as private. An allowed one installs unattended and its origin and
// integrity go to the audit log; any other takes a decision at the terminal.
// host-allow is no answer: it cannot hold a trust in a registry.
func (g *Gate) PrivateTerminus(code int, spec, ecosystem, label string, d Document) int {
	if code == PrivateAllowed {
		if d.Private.Extra == "" {
			g.Log(ecosystem, spec, "REFUSED_AUDIT_INFRA", "")
			return g.refuse(host.Policy, "safe: BLOCKED %s of %s — the private-registry decision carried no evidence (audit-infrastructure breakage, not a package finding); rerun install.sh; details: safe explain", label, spec)
		}
		g.Log(ecosystem, spec, "ALLOWED_VIA_PRIVATE_REGISTRY", d.Private.Extra)
		if ecosystem == "python" {
			g.Session.PrivatePython = true
		}
		return 0
	}
	detail, hint := or(d.Private.Detail, "the private registry trust needs an operator decision"), d.Private.Hint
	if !g.Host.OperatorTerminal() {
		if hint != "" {
			hint += "; "
		}
		g.Log(ecosystem, spec, "REFUSED_PRIVATE_NONTTY", d.Private.Decision)
		return g.refuse(host.Operator, "safe: BLOCKED %s of %s — %s; %sdetails: safe explain", label, spec, detail, hint)
	}
	g.Host.Printf("safe: %s: %s\n", spec, detail)
	if hint != "" {
		g.Host.Printf("safe: %s\n", hint)
	}
	switch g.Ask("safe: install this once anyway? [y/N] ") {
	case Yes:
		g.Log(ecosystem, spec, "PRIVATE_TTY_OVERRIDE", d.Private.Decision)
		return 0
	case Unanswered:
		return g.Unanswered(spec, ecosystem, label)
	}
	g.Log(ecosystem, spec, "REFUSED_PRIVATE_DECLINED", "")
	return g.refuse(host.Policy, "safe: BLOCKED %s of %s — private registry decision declined; details: safe explain", label, spec)
}

// AcceptRateLimit ends an audit whose only fault is Socket's rate limit. One
// yes covers the command: every other package is still audited, and any other
// outcome keeps its own end.
func (g *Gate) AcceptRateLimit(spec, ecosystem string) int {
	label := ecosystem + " install"
	if !g.Host.OperatorTerminal() {
		return g.refuse(host.Operator, "safe: BLOCKED %s of %s — Socket is rate-limited; accepting missing Socket scores requires the operator's interactive terminal; hand over the complete command with exact pinned versions; details: safe explain", label, spec)
	}
	if !g.Session.RateLimitAccepted {
		switch g.ConfirmRateLimit() {
		case Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		case No:
			return g.refuse(host.Policy, "safe: BLOCKED %s of %s — Socket is rate-limited and you declined this command's override; wait and retry; details: safe explain", label, spec)
		}
		g.Session.RateLimitAccepted = true
	}
	g.errorf("safe: %s — missing Socket score accepted for this command (rate limit).", spec)
	g.Log(ecosystem, spec, "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE", "")
	return 0
}

const replacedClosure = "was not what record-installed writes and was replaced by this answer alone"

// MarkInstalled records an install the operator confirmed, so that the same
// artifact from the same source needs no second answer here or on the
// machines that follow this one. verdict is the token of the answer: the
// auditor holds it against the document. An install goes on when the record
// fails, and one line says so.
func (g *Gate) MarkInstalled(spec, ecosystem string, result *AuditResult, verdict string) {
	g.Session.Confirmed = true
	name, _ := SplitSpec(spec)
	if result.File == "" || name == "" || !host.Executable(g.Host.Dir+"/safe-audit") {
		return
	}
	source := result.Source
	if source == "" {
		source = g.EffectiveSource(name, receiptEcosystem(ecosystem))
	}
	if source == "" {
		g.errorf("safe: could not record the confirmed install of %s for fleet follow (no source identity); the install proceeds", spec)
		return
	}
	// Only the operator's terminal may confirm, so the auditor reads it too.
	cmd := g.Auditor(context.Background(), "record-installed", "--result", result.File, "--verdict", verdict, "--source-id", source)
	var said strings.Builder
	cmd.Stdin, cmd.Stdout, cmd.Stderr = g.Host.Stdin, g.Host.Stdout, &said
	if cmd.Run() != nil {
		g.errorf("safe: could not record the confirmed install of %s for fleet follow; the install proceeds", spec)
	}
	if strings.Contains(said.String(), replacedClosure) {
		g.errorf("safe: project lane: an earlier closure confirmation entry for npm:%s %s", laneredact.Controls(spec), replacedClosure)
	}
}

// GrantHost records a standing host-allow grant after an install the operator
// accepted. safe-run audits the package again and asks once more, since a
// grant also lets it run on the host. A failure is said and changes nothing.
func (g *Gate) GrantHost(spec, ecosystem string) {
	if !Grantable(ecosystem) {
		g.errorf("safe: install proceeded; host-allow records standing grants only for npm and python, so none was recorded for %s (%s).", spec, ecosystem)
		return
	}
	if g.grant(spec, ecosystem) {
		g.errorf("safe: recorded a host-allow grant for %s (future reinstalls permitted)", spec)
	} else {
		g.errorf("safe: install proceeded, but the host-allow grant was not recorded; add it later: safe run host-allow add %s", spec)
	}
}

// GrantBlock records the override of an advisory block on the host-allow entry
// of that exact version. Signed exports carry it.
func (g *Gate) GrantBlock(target, ecosystem string) {
	if g.grant(target, ecosystem, "--accept-block") {
		g.errorf("safe: recorded the BLOCK override for %s", target)
	} else {
		g.errorf("safe: install proceeded, but the BLOCK override was not recorded; record it later: safe run host-allow add %s --accept-block", target)
	}
}

func (g *Gate) grant(spec, ecosystem string, options ...string) bool {
	args := append([]string{"host-allow", "add", spec}, options...)
	if CanonicalEcosystem(ecosystem) == "python" {
		args = append(args, "--ecosystem", "python")
	}
	cmd := g.Host.Sibling(context.Background(), "safe-run", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = g.Host.Stdin, g.Host.Stdout, g.Host.Stderr
	return cmd.Run() == nil
}
