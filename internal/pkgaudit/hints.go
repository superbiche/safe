package pkgaudit

import (
	"cmp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// outages are the causes that are a missing answer of a scanner and no
// finding about the package. The operator can accept them for one command.
// safe-run has the same set (tests/contract/drift.sh).
var outages = []string{"socket_unavailable", "socket_auth_failed", "socket_rate_limited", "socket_error", "osv_unavailable"}

func onlyOutages(causes []string) bool {
	return len(causes) > 0 && !slices.ContainsFunc(causes, func(cause string) bool { return !slices.Contains(outages, cause) })
}

func onlyRateLimit(causes []string) bool {
	return !slices.ContainsFunc(causes, func(cause string) bool { return cause != "socket_rate_limited" })
}

// pinCommand is the command that would grant this exact version, empty when
// no grant can: host-allow holds one version, of npm or Python.
func (t *audit) pinCommand(version string) string {
	if version == "" || !t.resolved.ok {
		return ""
	}
	switch grantEcosystem(t.q.ecosystem) {
	case "npm":
		return "safe run host-allow add " + t.q.name + "@" + version
	case "python":
		return "safe run host-allow add " + t.q.name + "@" + version + " --ecosystem python"
	}
	return ""
}

const malwareHint = "safe audit: known-malware record (OSV MAL-*) — do not install, do not pin around it; operator review only"

// A parent may capture the text report while the operator still sees the
// override question. Keep the missing check visible at the same terminal.
func (t *audit) capturedSocketHint(operator, stdoutTerminal bool) string {
	if operator && !stdoutTerminal && t.q.gate && !t.q.json && t.SocketConsent.Required {
		return t.Lines.Socket
	}
	return ""
}

// hints prints what to do about each cause, the most urgent first. pin is the
// one version a grant can cover, empty when the command brings in several. An
// outage must never read as a finding.
func (t *audit) hints(pin string, fixes []string) {
	if line := t.capturedSocketHint(t.host.OperatorTerminal(), host.IsTerminal(t.host.Stdout)); line != "" {
		t.host.Printf("Socket:      %s\n", line)
	}
	say := t.host.Errorf
	has := func(causes ...string) bool {
		return slices.ContainsFunc(causes, func(cause string) bool { return slices.Contains(t.Causes, cause) })
	}
	command := t.pinCommand(pin)
	// either is the grant, or the setting that accepts a cause for good.
	either := func(cause, note string) {
		if command != "" {
			say("safe audit: operator overrides: %s / add %s to install.auto_allow_tolerate", command, cause)
		} else {
			say("safe audit: operator override: add %s to install.auto_allow_tolerate%s", cause, note)
		}
	}
	if has("release_too_new") {
		say("safe audit: resolved version is younger than the release cooldown — waiting out install.cooldown_days is the default protection against compromised releases")
		if len(fixes) > 0 {
			say("safe audit: NOTE this version remediates %s — install.cooldown_security_fix=exempt (the default) would let a security fix through; this refusal comes from the enforce setting", strings.Join(fixes, ", "))
		}
		either("release_too_new", "")
	}
	if has("osv_malware") {
		say(malwareHint)
	}
	if has("socket_malware") {
		say("safe audit: Socket reports a critical supply-chain-risk alert — do not install or pin around it; operator review only")
	}
	if has("socket_unmapped") {
		say("safe audit: Socket reports a CRITICAL alert in a category safe cannot classify — treated as unresolved (adverse), NOT an infrastructure outage")
		if command != "" {
			say("safe audit: operator review, or pin the exact version if you accept it: %s", command)
		} else {
			say("safe audit: operator review only: safe audit package-audit %s --ecosystem %s --json", redactCredentials(t.q.name), t.q.ecosystem)
		}
	}
	if has("socket_disabled") {
		if t.q.ecosystem == "java" {
			say("safe audit: Socket has no Maven tier, so this check has no behavioral evidence — advisories, blocklist and release age still applied")
			say("safe audit: JVM/Maven is OSV-covered but not auto-gated (declarative builds have no wrappable install verb); to run this posture routinely: add socket_disabled to install.auto_allow_tolerate")
		} else {
			say("safe audit: the behavioral tier is off (install.socket.mode=never), so this check has no behavioral evidence — advisories, blocklist and release age still applied")
			say("safe audit: to run this posture routinely: add socket_disabled to install.auto_allow_tolerate; to re-enable the tier: set install.socket.mode=auto")
		}
	}
	if has("socket_not_found") {
		say("safe audit: Socket has no record of this package — an absence of behavioral data, NOT an outage; advisories, blocklist and release age still applied")
		either("socket_not_found", " (the only lane for ecosystems Socket cannot host-allow, e.g. go, cargo)")
	}
	if where := t.q.selection.npmProblem; where != "" {
		say("safe audit: could not read or parse %s. Check the file permissions and registry syntax, then retry", where)
	} else if has("custom_source") {
		say("safe audit: custom package source — public advisory evidence cannot vouch for a private artifact")
		say("safe audit: to trust this source permanently: add it to install.trusted_registries in ~/.config/safe/run/config.json (operator)")
	}
	if has("osv_affecting") && !has("osv_malware") {
		if command != "" {
			say("safe audit: to allow this exact version: %s", command)
		} else {
			say("safe audit: operator review: safe audit package-audit %s@<x.y.z> --ecosystem %s --json", redactCredentials(t.q.name), t.q.ecosystem)
		}
	}
	if has("socket_unavailable", "socket_auth_failed", "socket_rate_limited", "socket_error") {
		say("safe audit: socket score unavailable (%s) — infrastructure failure, NOT a package finding", cmp.Or(t.SocketDetail, "unknown cause"))
		say("safe audit: fix now: socket login (auth) / wait and retry (rate limit) / safe doctor (wiring); escalate to the operator if it persists")
	}
	if has("version_unresolved") {
		say("safe audit: could not resolve the target version for %s — pin an exact version and retry", redactCredentials(t.q.name))
		say("safe audit: inspect: safe audit package-audit %s@<x.y.z> --ecosystem %s", redactCredentials(t.q.name), t.q.ecosystem)
	}
	if has("osv_unavailable") {
		if _, err := host.Tool("curl"); err != nil {
			say("safe audit: no advisory was read: %s, then retry", host.Remedy("curl"))
		} else {
			say("safe audit: OSV advisory service unreachable — retry; if persistent, operator review")
		}
	}
	if has("socket_low_score", "socket_high_alert", "socket_critical_cve") {
		say("safe audit: Socket reports behavioral risk — operator review required (not auto-allowable)")
	}
}

// reviewHint names the command that shows the operator everything behind a
// block.
func (t *audit) reviewHint() {
	spec := redactCredentials(t.q.spec)
	if t.resolved.ok {
		spec = redactCredentials(t.exactSpec())
	}
	t.host.Errorf("safe audit: operator review required: safe audit package-audit %s --ecosystem %s --json", spec, t.q.ecosystem)
}
