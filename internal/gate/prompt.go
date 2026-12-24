package gate

import (
	"strings"

	"github.com/superbiche/safe/internal/host"
)

// Reply is the operator's answer to a question. A question is only put at the
// operator's terminal, and only the controlling terminal answers: no option,
// pipe or variable is an answer.
type Reply int

const (
	// Unanswered: the terminal closed, or nobody answered in time. It
	// authorizes nothing and is not a refusal by the operator either.
	Unanswered Reply = iota
	No
	Yes
	// Grant: yes, and record it for the next installs.
	Grant
)

// answer reads one line of the terminal.
func (g *Gate) answer() (line string, ok bool) {
	line, ok = g.Host.Answer()
	return strings.TrimSpace(line), ok
}

// Ask puts a yes/no question. Anything but yes is no.
func (g *Gate) Ask(format string, args ...any) Reply {
	g.Host.Printf(format, args...)
	line, ok := g.answer()
	switch {
	case !ok:
		return Unanswered
	case line == "y" || line == "Y" || line == "yes" || line == "YES":
		return Yes
	}
	return No
}

// ConfirmSocket asks whether Socket checks a fresh release before the install.
// Enter means yes; no installs without that check.
func (g *Gate) ConfirmSocket(spec string) Reply {
	return g.askYes("safe: %s resolves to a fresh (or unknown-age) release inside the Socket window — no behavioral evidence yet.\nsafe: run the Socket behavioral check now? [Y/n] ", spec)
}

// ConfirmSandbox asks to install in the sandbox, which contains what the
// missing signal could have told. Enter means yes; no installs on the host.
func (g *Gate) ConfirmSandbox(spec, cause string) Reply {
	return g.askYes("safe: %s for %s — the install would proceed WITHOUT the behavioral (Socket) signal; infrastructure failure, NOT a package finding.\n"+
		"safe: Y runs: %s\nsafe: install under the safe run sandbox instead? [Y/n] ", cause, spec, g.Sandbox)
}

// askYes puts a yes/no question whose answer is yes unless it is no.
func (g *Gate) askYes(format string, args ...any) Reply {
	g.Host.Printf(format, args...)
	line, ok := g.answer()
	switch {
	case !ok:
		return Unanswered
	case line == "n" || line == "N" || line == "no" || line == "NO":
		return No
	}
	return Yes
}

// ConfirmRateLimit asks to go on without Socket scores for the whole command.
func (g *Gate) ConfirmRateLimit() Reply {
	return g.Ask("safe: Socket is rate-limited. Approval covers missing Socket scores for this install command only; other security checks remain active.\nsafe: continue this install without Socket scores? [y/N] ")
}

// ConfirmPending asks to install before Socket scored a fresh release.
func (g *Gate) ConfirmPending(spec string) Reply {
	return g.Ask("safe: %s resolves to a fresh release whose Socket score is still pending — this install is not all-green.\nsafe: install now anyway? [y/N] ", spec)
}

// ConfirmTolerated asks about a warning that a grant or a setting lets pass.
func (g *Gate) ConfirmTolerated(spec string) Reply {
	return g.Ask("safe: %s's WARN passes via host-allow/tolerate — a deliberate grant, not an all-green check.\nsafe: install now anyway? [y/N] ", spec)
}

// ConfirmInfra asks to install without the signal of a service that is down.
func (g *Gate) ConfirmInfra(spec string) Reply {
	return g.Ask("safe: audit infrastructure is unavailable for %s — infrastructure breakage, NOT a package finding.\n"+
		"safe: proceeding installs %s WITHOUT the behavioral (Socket) signal; the recommended fix is to restore it (socket login / wait and retry / safe doctor).\n"+
		"safe: proceed without the behavioral signal? [y/N] ", spec, spec)
}

// ConfirmWarn asks to install despite a finding about the package. Grant is
// offered where host-allow holds grants; elsewhere "a" is a no, and never an
// install without the grant that was asked for.
func (g *Gate) ConfirmWarn(spec, ecosystem string) Reply {
	grant := "  "
	if Grantable(ecosystem) {
		grant = "  [a] accept and grant host execution  "
	}
	g.Host.Printf("safe: %s — safe audit returned WARN: a finding about the package (see the report above), not an audit-infrastructure outage.\n"+
		"safe: override deliberately? [y] accept this exact artifact%s[N] cancel: ", spec, grant)
	line, ok := g.answer()
	if !ok {
		return Unanswered
	}
	switch line {
	case "y", "Y", "yes", "YES":
		return Yes
	case "a", "A", "allow", "ALLOW":
		if Grantable(ecosystem) {
			return Grant
		}
	}
	return No
}

// ConfirmBlock asks for the exact name and version of a blocked artifact.
// Only an advisory block can be recorded.
func (g *Gate) ConfirmBlock(ecosystem string, d Document) Reply {
	target := d.Target()
	typed, record := "install once despite the BLOCK", false
	switch d.Block.Class {
	case "advisory":
		g.errorf("safe: %s is BLOCKED: critical advisories affect this exact version (%s).", target, strings.Join(d.Block.Advisories, ", "))
		g.errorf("safe: acceptance of this exact version and source is reused for future installs.")
		typed, record = "accept this exact artifact", Grantable(ecosystem)
	case "malware":
		g.errorf("safe: %s is BLOCKED: a known-malware record or a Socket critical supply-chain alert names it. Installing it runs code flagged as malicious; this override is never recorded.", target)
	case "blocklist":
		g.errorf("safe: %s is BLOCKED: this host's blocklist names it; this override is never recorded.", target)
	case "private":
		g.errorf("safe: %s is BLOCKED by its private registry trust: %s. This override is never recorded; a reviewed re-pin is safe run private-registry pin replace.",
			target, or(d.Block.Detail, "integrity or origin mismatch"))
	}
	if record {
		g.Host.Printf("safe: type %s to accept this exact artifact, or 'record %s' to also record a host-allow override (signed exports carry it to followed hosts); anything else cancels: ", target, target)
	} else {
		g.Host.Printf("safe: type %s to %s; anything else cancels: ", target, typed)
	}
	line, ok := g.answer()
	switch {
	case !ok:
		return Unanswered
	case line == target:
		return Yes
	case record && line == "record "+target:
		return Grant
	}
	return No
}

// Unanswered ends a command whose question got no answer. label is what was to
// happen: "npm install".
func (g *Gate) Unanswered(spec, ecosystem, label string) int {
	g.Log(ecosystem, spec, "REFUSED_CONFIRMATION_UNAVAILABLE", "")
	return g.refuse(host.Operator, "safe: BLOCKED %s of %s — could not confirm the operator's answer; run the command again and answer at an interactive terminal; details: safe explain", label, spec)
}

func or(text, instead string) string {
	if text == "" {
		return instead
	}
	return text
}
