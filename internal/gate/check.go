package gate

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// CheckMany checks packages in order and stops at the first refusal.
func (g *Gate) CheckMany(ecosystem string, specs ...string) int {
	if code := g.oneLine(ecosystem+" install", specs...); code != 0 {
		return code
	}
	for _, spec := range specs {
		if code := g.Check(spec, ecosystem); code != 0 {
			return code
		}
	}
	return 0
}

// Check audits one package and carries its outcome to its end: 0 to go on, or
// the status of the refusal it printed. A question the operator can answer is
// asked at their terminal; anywhere else the command stops and says so.
func (g *Gate) Check(spec, ecosystem string) int {
	key := fmt.Sprintf("%q %q %+v %t %q", ecosystem, spec, g.Selectors, g.Update, g.Dir)
	for _, passed := range g.Session.Passed {
		if passed.key == key {
			return 0
		}
	}
	code := g.check(spec, ecosystem, false)
	if code == 0 {
		g.Session.Passed = append(g.Session.Passed, Passed{spec, ecosystem, g.Session.outcome, key})
	}
	return code
}

func (g *Gate) check(spec, ecosystem string, consent bool) int {
	if missing, code := g.AuditorMissing(); missing {
		g.Session.outcome = NotAudited
		return code
	}
	result := g.Audit(AuditRequest{Package: spec, Ecosystem: ecosystem, SocketConsent: consent})
	defer result.Close()
	g.Session.outcome = result.Exit

	label := ecosystem + " install"
	// A release that is not all green is the installer's question.
	installer := label
	if g.Via != "" {
		installer = g.Via + " install"
	}
	log := func(decision string) { g.Log(ecosystem, spec, decision, "") }
	accept := func(decision, verdict string) int {
		log(decision)
		g.MarkInstalled(spec, ecosystem, result, verdict)
		return 0
	}
	refuse := func(decision string, code int, format string, args ...any) int {
		log(decision)
		return g.refuse(code, "%s", fmt.Sprintf(format, args...)+"; details: safe explain")
	}
	operator := g.Host.OperatorTerminal()

	switch result.Exit {
	case Clean:
		log("PROCEED")
		return 0

	case 1, Warned:
		if g.HostPinned(ecosystem, spec) {
			g.errorf("safe install: safe audit warned for %s; exact host-allow entry permits install", spec)
			log("HOST_ALLOW_OVERRIDE")
			return 0
		}
		if !operator {
			hint := AllowHint(spec, ecosystem)
			if sources, ok := strings.CutPrefix(result.Source, "explicit:"); ok && CanonicalEcosystem(ecosystem) == "npm" {
				for _, source := range strings.Fields(sources) {
					if strings.HasPrefix(source, "unreadable:") {
						hint = "repair the registry configuration reported above and retry"
						break
					}
				}
			}
			return refuse("REFUSED_WARN", host.Policy, "safe: BLOCKED %s of %s — safe audit verdict WARN; %s", label, spec, hint)
		}
		switch g.ConfirmWarn(spec, ecosystem) {
		case Yes:
			return accept("WARN_TTY_OVERRIDE", "WARN_TTY_OVERRIDE")
		case Grant:
			log("WARN_TTY_OVERRIDE_ALLOW")
			g.GrantHost(spec, ecosystem)
			g.MarkInstalled(spec, ecosystem, result, "WARN_TTY_OVERRIDE")
			return 0
		case Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		}
		return refuse("REFUSED_WARN_DECLINED", host.Policy, "safe: BLOCKED %s of %s — safe audit verdict WARN and you declined the override", label, spec)

	case RateLimited:
		if g.HostPinned(ecosystem, spec) {
			g.errorf("safe install: Socket is rate-limited for %s; exact host-allow entry permits install", spec)
			log("HOST_ALLOW_OVERRIDE")
			return 0
		}
		switch reply, asked := g.sandboxInstead(spec, ecosystem, "Socket is rate-limited"); {
		case asked && reply == Yes:
			return 0
		case asked && reply == Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		case asked:
			g.Session.RateLimitAccepted = true
		}
		if code := g.AcceptRateLimit(spec, ecosystem); code != 0 {
			return code
		}
		g.MarkInstalled(spec, ecosystem, result, "SOCKET_RATE_LIMIT_COMMAND_OVERRIDE")
		return 0

	case Outage:
		// A missing signal says nothing about the package, so no grant is
		// offered for it. One the operator gave before still counts.
		if g.HostPinned(ecosystem, spec) {
			g.errorf("safe install: safe audit warned for %s (audit infrastructure unavailable); exact host-allow entry permits install", spec)
			log("HOST_ALLOW_OVERRIDE")
			return 0
		}
		if !operator {
			return refuse("REFUSED_INFRA_NONTTY", host.Operator, "safe: BLOCKED %s of %s — audit infrastructure is unavailable (not a package finding); proceeding is a deliberate operator decision that needs an interactive terminal — re-run in a TTY to accept it, or fix the infra (socket login / wait / safe doctor)", label, spec)
		}
		reply, asked := g.sandboxInstead(spec, ecosystem, "audit infrastructure is unavailable")
		if asked && reply == Yes {
			return 0
		}
		if !asked {
			reply = g.ConfirmInfra(spec)
		} else if reply == No {
			// They install without the sandbox, which is the answer to the other question.
			reply = Yes
		}
		switch reply {
		case Yes:
			return accept("INFRA_TTY_OVERRIDE", "INFRA_TTY_OVERRIDE")
		case Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		}
		return refuse("REFUSED_INFRA_DECLINED", host.Policy, "safe: BLOCKED %s of %s — audit infrastructure is unavailable (not a package finding) and you declined to proceed without it; fix it (socket login / wait / safe doctor) and retry", label, spec)

	case AskSocket:
		if !operator {
			return refuse("REFUSED_CONSENT_NONTTY", host.Operator, "safe: BLOCKED %s of %s — fresh release inside the Socket window: an operator decides at an interactive terminal whether the Socket behavioral check runs (Y, default) or the install proceeds without it (n); hand over the complete command with exact pinned versions", installer, spec)
		}
		if consent {
			return refuse("REFUSED_CONSENT_CHANNEL", host.Policy, "safe: BLOCKED %s of %s — the consent re-check still asks for consent (consent channel broken); rerun install.sh or run safe doctor", installer, spec)
		}
		switch g.ConfirmSocket(spec) {
		case Unanswered:
			return g.Unanswered(spec, ecosystem, installer)
		case No:
			g.errorf("safe: %s — Socket check declined for this install; proceeding on advisories, blocklist and release age.", spec)
			return accept("SOCKET_CONSENT_DECLINED", "GO_SOCKET_DECLINED")
		}
		log("SOCKET_CONSENT_GRANTED")
		code := g.check(spec, ecosystem, true)
		if code == 0 {
			// The answer is about the first document, and it counts only when
			// the check it asked for let the package through.
			g.MarkInstalled(spec, ecosystem, result, "GO_SOCKET_CONFIRMED")
		}
		return code

	case SocketPending:
		if !operator {
			return refuse("REFUSED_PENDING_NONTTY", host.Operator, "safe: BLOCKED %s of %s — the Socket score for the fresh release is still pending, so this install is not all-green; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions", installer, spec)
		}
		switch g.ConfirmPending(spec) {
		case Yes:
			return accept("PENDING_SOCKET_TTY_OVERRIDE", "GO_PENDING_CONFIRMED")
		case Unanswered:
			return g.Unanswered(spec, ecosystem, installer)
		}
		return refuse("REFUSED_PENDING_DECLINED", host.Policy, "safe: BLOCKED %s of %s — Socket score pending and you declined; retry once the scan completes", installer, spec)

	case Tolerated:
		if !operator {
			return refuse("REFUSED_TOLERATED_NONTTY", host.Operator, "safe: BLOCKED %s of %s — the WARN passes via host-allow/tolerate but that is not an all-green check; an operator confirms it at an interactive terminal; hand over the complete command with exact pinned versions", installer, spec)
		}
		switch g.ConfirmTolerated(spec) {
		case Yes:
			return accept("TOLERATED_WARN_TTY_OVERRIDE", "TOLERATED_WARN_TTY_OVERRIDE")
		case Unanswered:
			return g.Unanswered(spec, ecosystem, installer)
		}
		return refuse("REFUSED_TOLERATED_DECLINED", host.Policy, "safe: BLOCKED %s of %s — tolerated WARN and you declined", installer, spec)

	// Three ways an exact version was accepted before. None is a clean audit,
	// so each has its own word in the log.
	case FollowedGrant:
		log("ALLOWED_VIA_FOLLOWED_GRANT")
		return 0
	case FollowedInstall:
		log("ALLOWED_VIA_FOLLOWED_INSTALL")
		return 0
	case LocalApproval:
		log("ALLOWED_VIA_LOCAL_APPROVAL")
		return 0

	case PrivateAllowed, PrivateDecision:
		return g.PrivateTerminus(result.Exit, spec, ecosystem, label, result.Document)

	case RecordedBlock, Blocked, BlockedGate:
		return g.BlockTerminus(result.Exit, spec, ecosystem, label, result)

	case TimedOut, 137:
		if g.StaleGO(ecosystem, spec) {
			g.errorf("safe install: safe audit timed out; proceeding on recorded GO check for %s (stale evidence)", spec)
			log("STALE_EVIDENCE")
			return 0
		}
		return g.noAudit(spec, ecosystem, label, "TIMEOUT_FAILCLOSED", "", "safe audit timed out (fail closed)", "retry or ask the operator")

	case CouldNotRun:
		if fault := g.cooldownFault(); fault != "" {
			return g.noAudit(spec, ecosystem, label, "REFUSED_AUDIT_INFRA", "", "safe audit could not run: "+fault+" (not a package finding)", "fix that key in "+g.Store("config.json")+" and retry")
		}
		return g.noAudit(spec, ecosystem, label, "REFUSED_AUDIT_INFRA", "", "safe audit could not run (audit-infrastructure breakage, not a package finding)", "rerun install.sh or run safe doctor")
	}
	return g.noAudit(spec, ecosystem, label, "REFUSED_AUDIT_ERROR", fmt.Sprintf("exit=%d", result.Exit),
		fmt.Sprintf("safe audit failed with exit %d (fail closed)", result.Exit), "ask the operator")
}

// sandboxInstead proposes the sandbox in place of a signal that is missing. The
// answer is for the whole command: a later package must not send it back to
// the host. asked is false when there is nothing to propose.
func (g *Gate) sandboxInstead(spec, ecosystem, cause string) (reply Reply, asked bool) {
	if g.Session.Contained {
		g.Log(ecosystem, spec, "SOCKET_FAIL_SANDBOX_ROUTE_ACTIVE", "")
		return Yes, true
	}
	if g.Sandbox == "" || g.Session.outsideSandbox || !g.Host.OperatorTerminal() {
		return No, false
	}
	reply = g.ConfirmSandbox(spec, cause)
	switch reply {
	case Yes:
		g.Log(ecosystem, spec, "SOCKET_FAIL_SANDBOX_FALLBACK", "")
		g.Session.Contained = true
	case No:
		g.Session.outsideSandbox = true
	}
	return reply, true
}

// noAudit ends a check that has no result at all. The operator may install
// this once without one; nothing is recorded, since nothing was learned.
func (g *Gate) noAudit(spec, ecosystem, label, decision, extra, why, remedy string) int {
	if g.Host.OperatorTerminal() {
		switch g.Ask("safe: %s — %s: no advisory, blocklist or malware check was made of it.\nsafe: the recommended fix: %s.\nsafe: install it WITHOUT an audit, this once? [y/N] ", spec, why, remedy) {
		case Yes:
			g.Log(ecosystem, spec, "NO_AUDIT_TTY_OVERRIDE", extra)
			return 0
		case Unanswered:
			return g.Unanswered(spec, ecosystem, label)
		}
	}
	g.Log(ecosystem, spec, decision, extra)
	return g.refuse(host.Policy, "safe: BLOCKED %s of %s — %s; %s; details: safe explain", label, spec, why, remedy)
}

// longestCooldown is the auditor's limit for install.cooldown_days.
const longestCooldown = 36500

// cooldownFault names the one setting that stops every audit.
func (g *Gate) cooldownFault() string {
	value := g.Config("install", "cooldown_days")
	days, ok := value.(float64)
	if text, isText := value.(string); isText {
		if strings.Trim(text, "0123456789") != "" || text == "" {
			return ""
		}
		var err error
		days, err = strconv.ParseFloat(text, 64)
		ok = err == nil || math.IsInf(days, 0)
	}
	if !ok || days != math.Floor(days) || days <= longestCooldown {
		return ""
	}
	shown := Text(value)
	if len(shown) > 40 {
		shown = shown[:40]
	}
	return "the configuration key install.cooldown_days is " + shown + ", and it takes a whole number of days from 0 to " + strconv.Itoa(longestCooldown)
}

// AllowHint is how the operator lets a refused package through. A grant always
// names an exact version.
func AllowHint(spec, ecosystem string) string {
	if !Grantable(ecosystem) {
		return "to allow: operator review — safe audit package-audit " + spec + " --ecosystem " + ecosystem
	}
	if _, version := SplitSpec(spec); version == "" {
		return "to allow: pin an exact version first (see the resolved-version hint above) — allow entries are never @latest"
	}
	if CanonicalEcosystem(ecosystem) == "python" {
		spec += " --ecosystem python"
	}
	return "to allow: ask the operator to run: safe run host-allow add " + spec + " — then retry"
}
