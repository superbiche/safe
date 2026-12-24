package pkgaudit

import (
	"io"
	"strings"

	"github.com/superbiche/safe/internal/auditcli"
	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/runstore"
)

// The project lane judges a whole install itself. It asks here what the
// operator, and the machines they trust, already accepted, and has the records
// removed that its judgment contradicts. Neither command can give an
// acceptance: only an audit and the operator's terminal do.

// publicArtifact is the artifact of a row. Every record the lane reads or
// removes is about the default registry of the ecosystem: a row from another
// host is none of them.
func publicArtifact(row auditcli.LaneRow) (artifact, bool) {
	eco, known := projectlane.EcosystemOf(row.Ecosystem)
	public := known && row.Name != "" && row.Version != "" && strings.EqualFold(row.Host, eco.Registry)
	return artifact{eco.Receipts, row.Name, row.Version, implicitDefault}, public
}

func (a *Auditor) laneRequest(verb, shape string) ([]auditcli.LaneRow, bool) {
	if host.IsTerminal(a.host.Stdin) {
		audittool.Errorf(a.host, "%s: the request is read from stdin; refusing to wait on a terminal", verb)
		return nil, false
	}
	raw, err := io.ReadAll(a.host.Stdin)
	if err == nil {
		var rows []auditcli.LaneRow
		if rows, err = auditcli.ParseLaneRequest(verb, raw); err == nil {
			return rows, true
		}
	}
	audittool.Errorf(a.host, "%s: expected %s on stdin", verb, shape)
	return nil, false
}

// An acceptance is one decision that covers an artifact: which advisories of
// it, or which causes of a warning.
type acceptance struct {
	Kind       string   `json:"kind"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Host       string   `json:"host"`
	Advisories []string `json:"advisories"`
	Causes     []string `json:"causes"`
}

// Acceptances is the "lane-acceptances" command.
func (a *Auditor) Acceptances() int {
	rows, ok := a.laneRequest("lane-acceptances", `{"candidates":[{"name","version","host","blocking_advisories":[...]}]}`)
	if !ok {
		return 1
	}
	// A store nobody can read accepts nothing.
	store, _ := a.readStore(installStore)
	answer := struct {
		SchemaVersion int          `json:"schema_version"`
		Acceptances   []acceptance `json:"acceptances"`
	}{1, []acceptance{}}
	for _, row := range rows {
		if id, ok := publicArtifact(row); ok {
			answer.Acceptances = append(answer.Acceptances, a.acceptances(store, id, row)...)
		}
	}
	return a.give(answer)
}

func (a *Auditor) acceptances(store map[string]any, id artifact, row auditcli.LaneRow) (out []acceptance) {
	accept := func(kind string, advisories, causes []string) {
		out = append(out, acceptance{kind, row.Name, row.Version, row.Host, some(advisories), some(causes)})
	}
	pin, pinned := a.hostGrant(id.ecosystem, row.Name, row.Version)
	if id.approved(store) || pinned && pin.followed == "" {
		accept("local_exact_approval", nil, nil)
	}
	if pinned {
		if s, ok := a.followedGrant(id.ecosystem, row.Name, pin); ok {
			accept("followed_grant", nil, nil)
			if s.overridesBlock(id.ecosystem, row.Name, pin, row.Advisories) {
				accept("followed_advisory_override", row.Advisories, nil)
			}
		}
	}
	_, installed := a.followedInstall(id.ecosystem, row.Name, row.Version)
	if !installed {
		_, installed = a.peerInstall(id, nil)
	}
	if installed {
		accept("followed_install_allowance", nil, nil)
	}
	if len(row.Advisories) > 0 {
		if _, ok := a.peerInstall(id, row.Advisories); ok {
			accept("followed_advisory_override", row.Advisories, nil)
		}
	}
	waits := func(wait bool) []string {
		if wait {
			return []string{"release_too_new"}
		}
		return nil
	}
	for _, d := range a.peerDecisions() {
		switch {
		case !d.Closure || d.Ecosystem != id.ecosystem || d.Name != row.Name || d.Version != row.Version:
		case d.ClosureBlock:
			accept("followed_closure_override", d.Advisories, nil)
		default:
			accept("followed_closure_allowance", d.Advisories, waits(d.Wait))
		}
	}
	for _, s := range a.statements() {
		if given, ok := s.closureAnswer(row.Name, row.Version); ok && id.ecosystem == "npm" {
			accept("followed_closure_allowance", given.advisories, waits(given.wait))
		}
	}
	if p := a.install(); p.autoAllow && len(p.tolerate) > 0 {
		accept("local_tolerance", nil, p.tolerate)
	}
	return out
}

// closureAnswer is what a statement says of a package as a dependency: the
// answer of the operator on its machine. One that is not exactly what safe
// writes says nothing.
func (s statement) closureAnswer(name, version string) (closureAnswer, bool) {
	if !projectlane.ValidClosureName(name) || !projectlane.ExactClosureVersion(version) {
		return closureAnswer{}, false
	}
	return readClosureAnswer(member(s.entry, "closure_allowances", "npm:"+name+"@"+version))
}

// readClosureAnswer reads {"advisories":[…],"wait":…}. An answer that accepts
// nothing is not one.
func readClosureAnswer(value any) (closureAnswer, bool) {
	entry, _ := value.(map[string]any)
	wait, isBool := entry["wait"].(bool)
	listed, isList := entry["advisories"].([]any)
	ids, err := texts(entry["advisories"])
	if err != nil || len(entry) != 2 || !isBool || !isList || !closureAdvisories(ids) || len(union(ids, nil)) != len(listed) ||
		len(ids) == 0 && !wait {
		return closureAnswer{}, false
	}
	return closureAnswer{advisories: union(ids, nil), wait: wait}, true
}

// Revoke is the "lane-revoke" command. It removes the receipts of exact
// artifacts and gives the names of those that had one. own_cleared says that
// every adverse signal of the artifact is one the operator already accepted:
// the records of that decision then stay.
func (a *Auditor) Revoke() int {
	rows, ok := a.laneRequest("lane-revoke", `{"identities":[{"name","version","host"}]}`)
	if !ok {
		return 1
	}
	type revoked struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	answer := struct {
		Revoked []revoked `json:"revoked"`
	}{[]revoked{}}
	err := a.editInstalls(false, func(store map[string]any) error {
		changed := false
		for _, row := range rows {
			id, ok := publicArtifact(row)
			if !ok {
				continue
			}
			removed := !(row.OwnCleared && ownDecision(store, id)) && dropReceipt(store, id)
			key := id.key() + "@" + id.version
			if record, found := closureRecords(store)[key]; found && !(row.OwnCleared && runstore.ValidClosureRecord(key, record)) {
				delete(closureRecords(store), key)
				removed = true
			}
			if !row.OwnCleared {
				// The approval is the operator's and stays. Other machines are
				// not told of it while the artifact is judged adverse.
				for _, approval := range approvals(store, id.key()) {
					if id.approvedBy(approval) && approval["allowed"] != nil {
						delete(approval, "allowed")
						changed = true
					}
				}
			}
			if removed {
				answer.Revoked = append(answer.Revoked, revoked{row.Name, row.Version})
				changed = true
			}
		}
		if !changed {
			return errUnchanged
		}
		return nil
	})
	if err != nil {
		return audittool.Fail(a.host, "lane-revoke: %v", err)
	}
	return a.give(answer)
}

// dropReceipt removes the evidence of one artifact from one source.
func dropReceipt(store map[string]any, id artifact) (removed bool) {
	packages, _ := store["packages"].(map[string]any)
	if receipt := packages[id.key()]; text(member(receipt, "version")) == id.version && receiptSource(receipt) == id.source {
		delete(packages, id.key())
		removed = true
	}
	sources, _ := member(store, "install_versions", id.key(), id.version).(map[string]any)
	if sources[id.source] != nil {
		delete(sources, id.source)
		removed = true
	}
	return removed
}
