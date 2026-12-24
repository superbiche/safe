package pkgaudit

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/runstore"
	"github.com/superbiche/safe/internal/verdict"
)

// Causes that are knowledge against a version, unlike a missing answer. They
// take away the clean evidence an earlier check recorded.
var adverseCauses = []string{"socket_low_score", "socket_critical_cve", "socket_high_alert", "socket_unmapped", "release_too_new"}

func (t *audit) adverse() bool {
	return len(t.advisories.Affecting) > 0 || !t.blocklistPasses() ||
		slices.ContainsFunc(t.Causes, func(cause string) bool { return slices.Contains(adverseCauses, cause) })
}

// warnedVersions are the versions a grant must cover to accept the warning.
// Only an advisory says which version it is about. Every other cause, known
// today or added later, stands for all of them.
func (t *audit) warnedVersions() []string {
	if slices.ContainsFunc(t.Causes, func(cause string) bool { return cause != "osv_affecting" }) {
		return t.resolved.versions
	}
	var affected []string
	for _, v := range t.versions {
		if len(v.Classification.Affecting) > 0 {
			affected = append(affected, v.Version)
		}
	}
	if len(affected) == 0 {
		return t.resolved.versions
	}
	return affected
}

func (t *audit) tolerated() bool {
	p := t.install()
	return p.autoAllow && t.resolved.ok && len(t.advisories.Affecting) == 0 && t.blocklistPasses() && len(t.Causes) > 0 &&
		!slices.ContainsFunc(t.Causes, func(cause string) bool { return !slices.Contains(p.tolerate, cause) })
}

// A gateRun is what the operator and the machines they trust already said of
// the artifact an audit judged.
type gateRun struct {
	*audit
	evidence string // the path of the result document, for the receipts
	id       artifact
	// single says the command installs one version. An approval names one
	// version, so it can speak for no other command.
	single   bool
	approved bool // the operator accepted this artifact at a terminal here
	pinned   bool // the operator's own host-allow entry names it
	// kept says the receipt of the package is a decision about this artifact
	// that still stands: a check nobody answered must not replace it.
	kept bool
	// stated says the approval itself carries the decision to other machines,
	// so the receipt is free to hold evidence.
	stated bool
}

// gate applies those decisions to the verdict, keeps the records and gives
// the exit status the install gates read. Its errors are failures of a store:
// a decision that cannot be recorded, or evidence that cannot be taken away,
// is not a pass.
func (t *audit) gate(evidence string) (int, error) {
	g := &gateRun{audit: t, evidence: evidence, id: t.artifact(t.version), single: t.resolved.single() != ""}
	store, err := t.readStore(installStore)
	if err != nil {
		return 0, err
	}
	if g.single {
		for _, row := range approvals(store, g.id.key()) {
			if g.id.approvedBy(row) {
				g.approved = true
				g.stated = g.stated || runstore.TravellingDecision(row) != ""
			}
		}
		pin, found := t.hostGrant(t.q.ecosystem, t.q.name, t.version)
		g.pinned = found && pin.followed == "" && g.id.source == implicitDefault
	}
	passes := t.Verdict != verdict.BLOCK && t.blocklistPasses()
	g.kept = passes && (g.approved || g.pinned) && ownDecision(store, g.id)
	if g.approved {
		if err := t.standing(g.id, passes); err != nil {
			return 0, err
		}
	}
	var code int
	switch t.Verdict {
	case verdict.GO:
		code, err = g.clean()
	case verdict.WARN:
		code, err = g.warned()
	default:
		code, err = g.blocked()
	}
	return code, err
}

func (g *gateRun) say(format string, args ...any) {
	g.host.Errorf("[safe audit] "+format, args...)
}

// accepted ends a check that the operator's own earlier answer covers.
func (g *gateRun) accepted() (int, error) {
	g.say("ALLOWED_VIA_LOCAL_APPROVAL: %s already accepted; no second confirmation", g.exactSpec())
	return exitLocalApproval, nil
}

// followed ends a check that a signed statement covers. covered is what the
// statement stands in for.
func (g *gateRun) followed(code int, s statement, version, covered string, causes []string) (int, error) {
	decision, event, reason := "ALLOWED_VIA_FOLLOWED_GRANT", "followed_grant", "followed_grant:"
	if code == exitFollowed {
		decision, event, reason = "ALLOWED_VIA_FOLLOWED_INSTALL", "followed_install", "followed_install:"
	}
	if !g.kept {
		reasons := append([]string{reason + s.origin, "followed_signer:" + s.signer, "covered:" + covered}, causes...)
		if err := g.writeReceipt(g.artifact(version), decision, reasons, g.evidence); err != nil {
			return 0, err
		}
	}
	g.log(map[string]any{
		"ts": g.stamp(), "event": event, "safe_version": g.host.Version, "ecosystem": g.q.ecosystem, "package": g.q.name, "version": version,
		"decision": decision, "covered": covered, "origin": s.origin, "generation": s.generation, "signer": s.signer, "warn_causes": some(causes),
	})
	if code == exitFollowed {
		g.say("%s (%s, %s): %s@%s was allowed to install on the origin (signed statement of generation %s); installing without a second confirmation",
			decision, s.origin, s.signer, g.q.name, version, s.generation)
	} else {
		g.say("%s (%s, %s): %s@%s is covered by the operator-signed grant of generation %s; installing without a second confirmation",
			decision, s.origin, s.signer, g.q.name, version, s.generation)
	}
	return code, nil
}

// elsewhere is the statement of a machine that installed this version.
func (g *gateRun) elsewhere(version string) (statement, bool) {
	if s, ok := g.followedInstall(g.q.ecosystem, g.q.name, version); ok {
		return s, true
	}
	if !g.single {
		return statement{}, false
	}
	return g.peerInstall(g.artifact(version), nil)
}

func (g *gateRun) clean() (int, error) {
	defer g.sayScripts()
	if g.SocketConsent.Required || g.SocketPending {
		// Nothing is wrong, but the check is not whole. The operator can have
		// answered already, on a machine this one follows.
		covered := "socket_pending"
		if g.SocketConsent.Required {
			covered = "socket_consent"
		}
		if pin, ok := g.hostGrant(g.q.ecosystem, g.q.name, g.resolved.versions...); ok {
			if s, ok := g.followedGrant(g.q.ecosystem, g.q.name, pin); ok {
				return g.followed(exitFollowedGrant, s, pin.version, covered, g.Causes)
			}
		}
		if g.single {
			if s, ok := g.elsewhere(g.version); ok {
				return g.followed(exitFollowed, s, g.version, covered, g.Causes)
			}
		}
	}
	if !g.SocketConsent.Required {
		if err := g.recordClean(); err != nil {
			return 0, err
		}
	}
	switch {
	case (g.SocketConsent.Required || g.SocketPending) && (g.approved || g.pinned):
		return g.accepted()
	case g.SocketConsent.Required:
		return exitConsent, nil
	case g.SocketPending:
		return exitPending, nil
	}
	return exitGO, nil
}

// recordClean keeps the evidence of a clean check. It serves a later check
// that cannot reach the services, so a check without its Socket score is kept
// under another word.
func (g *gateRun) recordClean() error {
	if !g.install().autoAllow || !g.resolved.ok || g.kept && (!g.stated || g.SocketPending) {
		return nil
	}
	word, socket := "GO", "socket_ok"
	switch {
	case g.SocketPending:
		word, socket = "GO_PENDING_SOCKET", "socket_score_pending"
	case g.socket.Status == "skipped":
		socket = "socket_disabled"
	case g.socket.Status == "out_of_scope":
		socket = "socket_out_of_scope"
	}
	osv, what := "osv_clean_for_version", "clean check"
	if len(g.advisories.Affecting) > 0 {
		// Advisories below high were read and do not gate. The record must not
		// say that there is none.
		osv, what = "osv_below_high_only", "GO check (below-high advisories informational)"
	}
	if err := g.writeReceipt(g.id, word, []string{osv, socket, "blocklist_pass"}, g.evidence); err != nil {
		return err
	}
	g.say("recorded %s: %s:%s (install-known)", what, g.q.ecosystem, g.exactSpec())
	return nil
}

// sayScripts names the command that lets the install scripts of a package run:
// they are skipped, and a tool that needs them would look broken later.
func (g *gateRun) sayScripts() {
	if g.q.ecosystem == "npm" && g.resolved.ok && g.resolved.scripts != nil && *g.resolved.scripts && !g.scriptsAllowed(g.q.name, g.version) {
		g.say("%s declares install scripts — they will be SKIPPED (global ignore-scripts); if the tool needs them: safe run scripts-allow add %[1]s (operator, TTY)", g.exactSpec())
	}
}

func (g *gateRun) warned() (int, error) {
	if g.adverse() && !g.kept {
		if err := g.dropReceipts(g.q.ecosystem, g.q.name, append(slices.Clone(g.resolved.versions), g.version)); err != nil {
			return 0, err
		}
	}
	warned := g.warnedVersions()
	if pin, ok := g.hostGrant(g.q.ecosystem, g.q.name, warned...); ok && g.resolved.ok {
		g.say("host-allow entry %s@%s matches every warned resolved version; allowing", g.q.name, pin.version)
		if s, ok := g.followedGrant(g.q.ecosystem, g.q.name, pin); ok {
			return g.followed(exitFollowedGrant, s, pin.version, "warn", g.Causes)
		}
		if g.approved || pin.followed == "" && g.id.source == implicitDefault {
			return g.accepted()
		}
		return exitTolerated, nil
	}
	if g.resolved.ok && len(warned) == 1 {
		if s, ok := g.elsewhere(warned[0]); ok {
			return g.followed(exitFollowed, s, warned[0], "warn", g.Causes)
		}
	}
	if g.tolerated() {
		if !g.kept {
			if err := g.writeReceipt(g.id, "WARN_TOLERATED", g.Causes, g.evidence); err != nil {
				return 0, err
			}
		}
		g.say("WARN causes tolerated by install.auto_allow_tolerate (%s); allowing %s", strings.Join(g.Causes, ","), g.exactSpec())
		if g.approved || g.id.source == implicitDefault {
			return g.accepted()
		}
		return exitTolerated, nil
	}
	pin := ""
	if len(warned) == 1 {
		pin = warned[0]
	}
	outage := len(g.advisories.Affecting) == 0 && g.blocklistPasses() && onlyOutages(g.Causes)
	if outage {
		// Said even when an earlier answer covers it: somebody has to repair it.
		g.hints(pin, g.fixes)
	}
	if g.approved || g.pinned {
		return g.accepted()
	}
	if !outage {
		g.hints(pin, g.fixes)
		return exitWarn, nil
	}
	if !slices.ContainsFunc(g.Causes, func(cause string) bool { return cause != "socket_rate_limited" }) {
		return exitRateLimit, nil
	}
	return exitInfra, nil
}

// blocked lets a block through only on the operator's own word about these
// very advisories. Malware, a supply-chain alert and the blocklist are never
// an advisory: each install that goes over them is a new decision at the
// terminal.
func (g *gateRun) blocked() (int, error) {
	if err := g.dropReceipts(g.q.ecosystem, g.q.name, append(slices.Clone(g.resolved.versions), g.version)); err != nil {
		return 0, err
	}
	ids := g.Block.Advisories
	pin, covered := grant{}, false
	if g.single && g.Block.Class == "advisory" {
		causes := slices.Clone(g.Causes)
		for _, id := range ids {
			causes = append(causes, "block_advisory:"+id)
		}
		var found bool
		if pin, found = g.hostGrant(g.q.ecosystem, g.q.name, g.version); found {
			if s, ok := g.followedGrant(g.q.ecosystem, g.q.name, pin); ok && s.overridesBlock(g.q.ecosystem, g.q.name, pin, ids) {
				return g.followed(exitFollowedGrant, s, pin.version, "block_override", causes)
			}
			covered = covers(pin.overrides, ids)
		}
		if s, ok := g.peerInstall(g.id, ids); ok && len(ids) > 0 {
			return g.followed(exitFollowed, s, g.version, "block_override", causes)
		}
		if g.approved || g.pinned {
			if covered {
				g.say("BLOCK covered by the operator override recorded on this host for %s (accepted: %s)", g.exactSpec(), strings.Join(ids, ", "))
			}
			return g.accepted()
		}
	}
	if covered {
		g.say("BLOCK covered by the operator override recorded on this host for %s (accepted: %s); an operator confirms the install at an interactive terminal",
			g.exactSpec(), strings.Join(ids, ", "))
		return exitBlockCovered, nil
	}
	g.hints(g.version, nil)
	g.reviewHint()
	if !g.single {
		g.host.Errorf("safe audit: no exact version to override — pin one exact version to reach the operator override at an interactive terminal")
	}
	return exitBlock, nil
}
