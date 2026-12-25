package pkgaudit

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/runstore"
)

// grantEcosystem is the one name of an ecosystem in the operator's grants and
// in signed statements. A grant written under another name of the same
// ecosystem still counts.
func grantEcosystem(name string) string {
	switch name {
	case "py", "python", "uv", "pipx", "pypi":
		return "python"
	case "npm", "bun":
		return "npm"
	}
	return name
}

// identity names an artifact in signed statements.
func identity(ecosystem, name, version string) string {
	return grantEcosystem(ecosystem) + ":" + name + "@" + version
}

// A grant is the operator's host-allow entry of a package.
type grant struct {
	version string
	// followed is the machine whose signed export the entry comes from, empty
	// for the operator's own entry on this one.
	followed string
	// overrides are the advisories a recorded override of a block accepts.
	overrides []string
}

// hostGrant is the entry that covers every one of the versions. An entry
// holds one exact version, so it can never cover several. Only the ecosystems
// that "host-allow add" accepts can match: an entry written by hand for
// another one has no authority.
func (a *Auditor) hostGrant(ecosystem, name string, versions ...string) (grant, bool) {
	ecosystem = grantEcosystem(ecosystem)
	store, err := a.readStore("host-allow.json")
	entry := member(store, "packages", name)
	version := text(member(entry, "version"))
	if err != nil || version == "" || len(versions) == 0 || ecosystem != "npm" && ecosystem != "python" {
		return grant{}, false
	}
	if granted := cmp.Or(text(member(entry, "ecosystem")), "npm"); grantEcosystem(granted) != ecosystem {
		return grant{}, false
	}
	if slices.ContainsFunc(versions, func(v string) bool { return v != version }) {
		return grant{}, false
	}
	g := grant{version: version, followed: text(member(entry, "followed_from"))}
	if accepted, err := texts(member(entry, "block_override", "advisories")); err == nil {
		g.overrides = accepted
	}
	return g, true
}

// texts reads a list that holds strings only.
func texts(value any) ([]string, error) {
	var out []string
	for _, item := range list(value) {
		word, ok := item.(string)
		if !ok {
			return nil, errShape
		}
		out = append(out, word)
	}
	return out, nil
}

// covers reports whether every one of the needed advisories was accepted. A
// new one asks again.
func covers(accepted, needed []string) bool {
	return len(needed) > 0 && !slices.ContainsFunc(needed, func(id string) bool { return !slices.Contains(accepted, id) })
}

// scriptsAllowed reports whether the operator lets this version run its
// install scripts.
func (a *Auditor) scriptsAllowed(name, version string) bool {
	store, err := a.readStore("scripts-allow.json")
	return err == nil && version != "" && text(member(store, "packages", name, "version")) == version
}

// A statement is the last verified statement of a machine this one follows.
type statement struct {
	origin     string
	generation string
	signer     string
	entry      any
}

var fingerprint = regexp.MustCompile(`\A([A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})\z`)

// statements are those whose signer the operator still pins: to remove a pin
// withdraws everything its owner signed.
func (a *Auditor) statements() []statement {
	ledger, ledgerErr := a.readStore("follow-state.json")
	config, configErr := a.readStore("config.json")
	pinned, err := texts(member(config, "follow", "signers"))
	if ledgerErr != nil || configErr != nil || err != nil ||
		slices.ContainsFunc(pinned, func(signer string) bool { return !fingerprint.MatchString(signer) }) {
		return nil
	}
	origins, _ := ledger["origins"].(map[string]any)
	var out []statement
	for _, origin := range sortedKeys(origins) {
		s := statement{origin, text(member(origins[origin], "accepted")), strings.ToUpper(text(member(origins[origin], "signer"))), origins[origin]}
		if s.origin != "" && s.generation != "" && s.signer != "" &&
			slices.ContainsFunc(pinned, func(signer string) bool { return strings.ToUpper(signer) == s.signer }) {
			out = append(out, s)
		}
	}
	return out
}

func (s statement) lists(member1, id string) bool {
	return slices.ContainsFunc(list(member(s.entry, member1)), func(item any) bool { return item == id })
}

// followedGrant is the signed statement behind a host-allow entry. The entry
// alone is not enough: the statement must still name this exact artifact in
// this ecosystem, and a signed statement speaks of the public default source
// only.
func (a *Auditor) followedGrant(id artifact, g grant) (statement, bool) {
	if id.source != implicitDefault {
		return statement{}, false
	}
	var found []statement
	for _, s := range a.statements() {
		if s.lists("applied", id.name+"@"+g.version) && s.lists("granted", identity(id.ecosystem, id.name, g.version)) {
			found = append(found, s)
		}
	}
	for _, s := range found {
		if s.origin == g.followed {
			return s, true
		}
	}
	if len(found) == 0 {
		return statement{}, false
	}
	return found[0], true
}

// overridesBlock reports whether the statement accepts the advisories. Only
// an entry this machine took from that very origin counts: one the operator
// wrote here keeps its own confirmation.
func (s statement) overridesBlock(ecosystem, name string, g grant, advisories []string) bool {
	accepted, err := texts(member(s.entry, "block_overrides", identity(ecosystem, name, g.version)))
	return err == nil && g.followed == s.origin && covers(accepted, advisories)
}

// followedInstall is the statement of a machine that already installed this
// exact artifact from the public default source. It allows an install here,
// and nothing else.
func (a *Auditor) followedInstall(id artifact) (statement, bool) {
	if id.source != implicitDefault {
		return statement{}, false
	}
	named := identity(id.ecosystem, id.name, id.version)
	for _, s := range a.statements() {
		if s.lists("installed", named) {
			return s, true
		}
	}
	return statement{}, false
}

// A PeerDecision is one decision of an install peer, from its own signed
// statement.
type PeerDecision struct {
	Ecosystem, Name, Version string
	Advisories               []string
	Closure                  bool // about a dependency, not an install by name
	ClosureBlock, Wait       bool
	// Source is the digest of the source's identity, empty for the default.
	Source string

	Origin, Generation, Signer string
}

func (a *Auditor) peerDecisions() []PeerDecision {
	if !a.peersRead {
		a.peersRead = true
		a.decisions = a.peers.Decisions()
	}
	return a.decisions
}

// peerInstall is the decision of a peer on this artifact. With advisories, one
// peer must have accepted all of them: two half answers are not an answer.
func (a *Auditor) peerInstall(id artifact, advisories []string) (statement, bool) {
	source := ""
	if id.source != implicitDefault {
		source = digest([]byte(id.source))
	}
	ecosystem := runstore.PeerEcosystem(id.ecosystem)
	for _, d := range a.peerDecisions() {
		if d.Closure || d.Source != source || d.Ecosystem != ecosystem || d.Name != id.name || d.Version != id.version ||
			len(advisories) > 0 && !covers(d.Advisories, advisories) {
			continue
		}
		return statement{origin: d.Origin, generation: d.Generation, signer: d.Signer}, true
	}
	return statement{}, false
}
