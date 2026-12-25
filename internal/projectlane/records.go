package projectlane

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Install records (spec 1625, "Records and export").
//
// The decision says which artifacts the command may leave an install record for; the gate writes them, and only after the
// binder reports a verified, published tree. Records are for NAMED ROOTS only, as today's gate records a named install and
// never the transitive packages a project install brings: a record is exported as an install allowance, which lets a
// follower install that exact version by name in place of the Socket consent, pending and warning outcomes, so it must rest
// on a Socket reading of the artifact. The kinds that are eligible:
//
//   - a named root the command introduces whose OWN evidence is complete (its advisory reading, its publish time and its
//     Socket reading) and clean or below high (verdict GO);
//   - a named root cleared by the operator's local standing tolerance (verdict WARN_TOLERATED).
//
// Every introduced artifact nobody named is excluded, whatever its evidence; so is a root whose Socket reading is anything
// but clear or tolerated. A bare install, update, ci, dedupe or prune names no root and records nothing.
//
// A third kind, a named root whose outcome the operator CONFIRMED at a terminal, is the operator terminal's ticket (1684):
// it needs a prompt, and its place is here, next to the other two, as a record of the confirmed outcome.
//
// Never recorded: an artifact that passed only because its advisories were already present in the project (any advisory at
// high or above on the artifact itself, introduced or not, disqualifies it), one cleared by another authority (a local
// approval, a followed grant, a followed install allowance: that decision is already stored, or is another origin's and is
// never exported again), a command confirmed on missing evidence, a block override, the one-shot route.

// Record verdicts, the tokens `install-known.json` holds and the signed export reads. The gate does not write them: it asks
// today's auditor to audit the root, and that audit decides what it records.
const (
	RecordClean     = "GO"
	RecordTolerated = "WARN_TOLERATED"
)

// RecordItem is one named root the decision leaves eligible for an install record. It is a filter, never a verdict the
// gate takes to a store.
type RecordItem struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Host    string `json:"host"`
	Verdict string `json:"verdict"`
}

// recordsFor lists the eligible named roots of a CLEAR decision. It is empty for any other outcome.
func recordsFor(report Report, in Input, evidence evidenceIndex) []RecordItem {
	records := []RecordItem{}
	if report.Outcome.Status != "clear" || commandExcluded(report, in) {
		return records
	}
	introduced := map[ArtifactKey]struct{}{}
	for _, item := range report.Difference.Introduced {
		introduced[item.ArtifactKey] = struct{}{}
	}
	blockSet := map[string]struct{}{}
	for _, severity := range in.Evidence.Policy.BlockSeverities {
		blockSet[severity] = struct{}{}
	}
	waits := map[Identity]CooldownWait{}
	if report.Cooldown != nil {
		for _, wait := range report.Cooldown.Waits {
			waits[Identity{Name: wait.Name, Version: wait.Version}] = wait
		}
	}
	roots := map[Identity]SocketRootReport{}
	if report.Socket != nil {
		for _, root := range report.Socket.Roots {
			roots[Identity{Name: root.Name, Version: root.Version}] = root
		}
	}
	// with a cooldown set, the publish time of a root is part of its evidence: an exact reading of the registry's own record
	// (a bound from the document's last-modified time is not one). With the cooldown off (days 0) the operator has switched
	// age off, and a root is as eligible as today's gate makes it.
	needsPublishTime := in.Releases != nil && in.Releases.Policy.CooldownDays > 0
	published := map[Identity]struct{}{}
	if in.Releases != nil {
		for _, reading := range in.Releases.Identities {
			if reading.Status == ReadingRead {
				published[Identity{Name: reading.Name, Version: reading.Version}] = struct{}{}
			}
		}
	}
	seen := map[Identity]struct{}{}
	for _, occurrence := range in.Target.Occurrences {
		identity := occurrence.Identity()
		if _, dup := seen[identity]; dup || !occurrence.Public || occurrence.Kind != KindRegistry || occurrence.covered() || occurrence.Host == "" {
			continue
		}
		if _, isNew := introduced[occurrence.Key()]; !isNew {
			continue
		}
		seen[identity] = struct{}{}
		root, named := roots[identity]
		if !named {
			continue // nobody named it: no Socket reading, no record
		}
		// one eligibility rule for both writers, over the root and the bytes it carries (a bundled member is the root's own
		// bytes): nothing here is accepted by an answer, so any advisory at high or above on those bytes, introduced or not,
		// excludes the root
		if !rootBytesEligible(in, evidence, blockSet, identity, occurrence.Host, needsPublishTime, published, nil) {
			continue
		}
		tolerated := false
		if wait, waited := waits[identity]; waited {
			if !onlyTolerance(wait.ClearedBy) {
				continue
			}
			tolerated = true
		}
		switch {
		case root.Outcome == SocketClear:
		case onlyTolerance(root.ClearedBy):
			tolerated = true
		default:
			continue // cleared by another authority, or confirmed at a terminal (1684): not this ticket's record
		}
		item := RecordItem{Name: identity.Name, Version: identity.Version, Host: occurrence.Host, Verdict: RecordClean}
		if tolerated {
			item.Verdict = RecordTolerated
		}
		records = append(records, item)
	}
	return records
}

// rootBytes is the root and every member of the same source its bytes carry.
func rootBytes(in Input, identity Identity, host string) []Identity {
	out := []Identity{identity}
	for _, member := range in.Target.Occurrences {
		if member.CoveredBy != "" && member.coverName == identity.Name && member.coverVersion == identity.Version && strings.EqualFold(member.Host, host) {
			out = append(out, member.Identity())
		}
	}
	return out
}

// rootBytesEligible is THE eligibility rule of a record, ordinary or confirmed: the root's own evidence is complete, its publish
// time is read where a cooldown is set, and no advisory at high or above stands on any byte it carries unless `accepted` says the
// operator accepted that exact finding in this command (the ordinary writer accepts none).
func rootBytesEligible(in Input, evidence evidenceIndex, blockSet map[string]struct{}, identity Identity, host string, needsPublishTime bool, published map[Identity]struct{}, accepted func(member Identity, id string) bool) bool {
	read, ok := evidence[identity]
	if !ok || read.Coverage != CoverageComplete {
		return false
	}
	if _, read := published[identity]; needsPublishTime && !read {
		return false
	}
	for _, member := range rootBytes(in, identity, host) {
		for _, hit := range evidence[member].Advisories {
			if !hit.Malware && severityClass(hit.Severity, blockSet) == AdvisoryBelowHigh {
				continue
			}
			if accepted == nil || !accepted(member, hit.ID) {
				return false
			}
		}
	}
	return true
}

func onlyTolerance(kinds []string) bool {
	return len(kinds) == 1 && kinds[0] == AcceptLocalTolerance
}

// ownEvidence is the evidence with the operator's own authorities on this machine alone: the local exact approval (the
// source-bound consent, or an exact local pin) and the standing tolerance. No followed kind is left in it.
func ownEvidence(doc Evidence) Evidence {
	own := doc
	own.Acceptances = nil
	for _, acceptance := range doc.Acceptances {
		if acceptance.Kind == AcceptLocalExact || acceptance.Kind == AcceptLocalTolerance {
			own.Acceptances = append(own.Acceptances, acceptance)
		}
	}
	return own
}

// adverseSignal is one adverse signal on an exact identity, as the operator's own authority may clear it: never (malice, a
// blocking advisory, a Socket block), or as the decision clears its class: by an approval given for that class and, where
// the signal has causes (an adverse Socket outcome, a wait), by a standing tolerance that lists them.
type adverseSignal struct {
	never      bool
	clearClass string
	causes     []string
}

// ownClears asks the decision's own clearing rules (clearingAcceptance, then tolerates: what introducedAdvisories and
// waitCleared ask) about ONE occurrence, with the operator's own authorities alone. A signal a followed authority clears is
// the operator's own only when the approval or the tolerance would clear it without that authority.
func ownClears(occurrence Occurrence, signal adverseSignal, own Evidence, target Graph) bool {
	if signal.never {
		return false
	}
	if _, ok := clearingAcceptance(AdvisoryAdverse, signal.clearClass, "", occurrence, own, nil, nil); ok {
		return true
	}
	_, ok := tolerates(occurrence, own, target, signal.causes)
	return ok
}

// adverseIdentities lists the exact artifacts (name, version, source host) the decision established adverse evidence on:
// the identity the evidence is on (malice, a blocking or adverse introduced advisory, a Socket adverse/blocked finding on
// a named root, a version inside the cooldown) AND the artifact whose bytes carry it (a bundled member's covering
// artifact). Every artifact is listed whatever the outcome, so that a clean GO receipt (which the timeout fallback reads as
// clean evidence) is always removed when the evidence is adverse.
//
// OwnCleared is a statement about ONE artifact, as a receipt is of one artifact: true only when the operator's own authority
// on this machine (ownEvidence) clears EVERY adverse signal on every occurrence of that name, version and host, and on the
// bytes it covers. It is false on any malice signal, blocking advisory or Socket block, on a signal nothing clears, and on
// one only a followed authority clears. It is not read off an item's Cleared: an advisory item names every version of the
// package that carries the advisory and is cleared for all of them or for none, so a version the operator approved would be
// called uncleared because a sibling version in the same tree is not approved, and its receipt withdrawn although the
// origin still lets that version pass. `safe audit lane-revoke` uses OwnCleared to keep the receipts that record the
// operator's decision (WARN_TTY_OVERRIDE, GO_SOCKET_DECLINED, GO_PENDING_CONFIRMED, WARN_TOLERATED).
func adverseIdentities(report Report, in Input) []AdverseItem {
	signals := map[Identity][]adverseSignal{}
	add := func(name, version string, signal adverseSignal) {
		identity := Identity{Name: name, Version: version}
		signals[identity] = append(signals[identity], signal)
	}
	for _, item := range report.Malice {
		for _, version := range item.Versions {
			add(item.Name, version, adverseSignal{never: true})
		}
	}
	for _, item := range report.Advisories.Introduced {
		switch item.Class {
		case AdvisoryBlocking:
			for _, version := range item.Versions {
				add(item.Name, version, adverseSignal{never: true})
			}
		case AdvisoryAdverse:
			for _, version := range item.Versions {
				add(item.Name, version, adverseSignal{clearClass: ClassAdverseAdvisory})
			}
		}
	}
	if report.Socket != nil {
		// the causes a tolerance has to list are the reading's own (judgeSocket clears an adverse root with them)
		rootCauses := map[Identity][]string{}
		if in.Socket != nil {
			for _, root := range in.Socket.Roots {
				rootCauses[Identity{Name: root.Name, Version: root.Version}] = root.Causes
			}
		}
		for _, root := range report.Socket.Roots {
			switch root.Outcome {
			case SocketBlocked:
				add(root.Name, root.Version, adverseSignal{never: true})
			case SocketAdverse:
				add(root.Name, root.Version, adverseSignal{clearClass: ClassSocketRoot, causes: rootCauses[Identity{Name: root.Name, Version: root.Version}]})
			}
		}
	}
	if report.Cooldown != nil {
		for _, wait := range report.Cooldown.Waits {
			add(wait.Name, wait.Version, adverseSignal{clearClass: ClassWait, causes: waitCauses()})
		}
	}
	own := ownEvidence(in.Evidence)
	type key struct{ name, version, host string }
	items := map[key]bool{}
	record := func(k key, ownCleared bool) {
		if prev, seen := items[k]; !seen {
			items[k] = ownCleared
		} else {
			items[k] = prev && ownCleared
		}
	}
	for _, occurrence := range in.Target.Occurrences {
		onIt, adverse := signals[occurrence.Identity()]
		if !adverse || !occurrence.Public || occurrence.Host == "" {
			continue
		}
		cleared := true
		for _, signal := range onIt {
			if !ownClears(occurrence, signal, own, in.Target) {
				cleared = false
				break
			}
		}
		host := strings.ToLower(occurrence.Host)
		record(key{occurrence.Name, occurrence.Version, host}, cleared)
		coverName, coverVersion := coverArtifact(occurrence)
		record(key{coverName, coverVersion, host}, cleared)
	}
	out := make([]AdverseItem, 0, len(items))
	for k, own := range items {
		out = append(out, AdverseItem{Name: k.name, Version: k.version, Host: k.host, OwnCleared: own})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// wantedAcceptances lists the artifacts whose standing acceptances the decision would use: for every item still
// outstanding, the artifact whose bytes carry it, with the blocking advisories introduced under those bytes.
func wantedAcceptances(report Report, in Input) []WantedAcceptance {
	type key struct{ name, version, host string }
	wanted := map[key]map[string]struct{}{}
	add := func(name, version string) {
		for _, occurrence := range in.Target.Occurrences {
			if occurrence.Name != name || occurrence.Version != version || !occurrence.Public || occurrence.Host == "" {
				continue
			}
			coverName, coverVersion := coverArtifact(occurrence)
			k := key{coverName, coverVersion, strings.ToLower(occurrence.Host)}
			if wanted[k] == nil {
				wanted[k] = map[string]struct{}{}
			}
			for id := range report.coverBlocking[coverKey(occurrence)] {
				wanted[k][id] = struct{}{}
			}
		}
	}
	for _, item := range report.Advisories.Introduced {
		if item.Class == AdvisoryBelowHigh || item.Cleared {
			continue
		}
		for _, version := range item.Versions {
			add(item.Name, version)
		}
	}
	if report.Cooldown != nil {
		for _, wait := range report.Cooldown.Waits {
			if !wait.Cleared {
				add(wait.Name, wait.Version)
			}
		}
	}
	if report.Socket != nil {
		for _, root := range report.Socket.Roots {
			if !root.Cleared {
				add(root.Name, root.Version)
			}
		}
	}
	out := make([]WantedAcceptance, 0, len(wanted))
	for k, ids := range wanted {
		out = append(out, WantedAcceptance{Name: k.name, Version: k.version, Host: k.host, BlockingAdvisories: sortedIDs(ids)})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].Host < out[j].Host
	})
	return out
}

// commandExcluded says whether this command may leave any install record at all: never a command confirmed on missing evidence
// or on a Socket outage, one that carries a malice override, or one that carries a block override (an answer to a blocking
// advisory): the command was not judged clean, whatever its other roots are.
func commandExcluded(report Report, in Input) bool {
	if in.Confirmations.EvidenceGap && len(report.Coverage) > 0 {
		return true
	}
	if len(in.Confirmations.Socket) > 0 || len(in.Confirmations.PrivateReview) > 0 {
		return true
	}
	for _, item := range report.Malice {
		if item.Overridden {
			return true
		}
	}
	for _, answer := range in.Evidence.Answered {
		if answer.Class == ClassBlockingAdvisory {
			return true
		}
	}
	return false
}

// ConfirmedRecord is a named root whose outcome the operator confirmed, with the token today's operator-terminal record path
// writes for it.
type ConfirmedRecord struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Token    string `json:"token"`
	GateExit int    `json:"gate_exit"`
}

var confirmedTokenRank = map[string]int{"WARN_TTY_OVERRIDE": 3, "GO_PENDING_CONFIRMED": 2, "GO_SOCKET_DECLINED": 1}
var confirmedTokenExit = map[string]int{"WARN_TTY_OVERRIDE": 10, "GO_PENDING_CONFIRMED": 14, "GO_SOCKET_DECLINED": 13}

// confirmedRecordsFor lists, from the FINAL decision, the named roots the operator confirmed that may be recorded after a
// verified publication: introduced by this command, a public registry artifact, named (it has a Socket row), not rested on a
// followed authority in any class, in a command nothing excludes.
func confirmedRecordsFor(report Report, in Input, evidence evidenceIndex) []ConfirmedRecord {
	out := []ConfirmedRecord{}
	if report.Outcome.Status != "clear" || commandExcluded(report, in) || report.Socket == nil {
		return out
	}
	introduced := map[Identity]struct{}{}
	introducedKeys := map[ArtifactKey]struct{}{}
	for _, item := range report.Difference.Introduced {
		introducedKeys[item.ArtifactKey] = struct{}{}
	}
	for _, occurrence := range in.Target.Occurrences {
		if _, isNew := introducedKeys[occurrence.Key()]; isNew && occurrence.Public && occurrence.Kind == KindRegistry && !occurrence.covered() {
			introduced[occurrence.Identity()] = struct{}{}
		}
	}
	roots := map[Identity]SocketRootReport{}
	for _, root := range report.Socket.Roots {
		roots[Identity{Name: root.Name, Version: root.Version}] = root
	}
	followed := hasFollowedAcceptance
	// the authority used for each occurrence on the root's bytes, through the covering relation: a member's followed advisory
	// clearance is the root's
	reliesOnFollowed := func(identity Identity, host string) bool {
		bytes := map[Identity]struct{}{}
		for _, member := range rootBytes(in, identity, host) {
			bytes[member] = struct{}{}
		}
		for _, item := range report.Advisories.Introduced {
			if !followed(item.ClearedBy) {
				continue
			}
			for _, version := range item.Versions {
				if _, carried := bytes[Identity{Name: item.Name, Version: version}]; carried {
					return true
				}
			}
		}
		if report.Cooldown != nil {
			for _, wait := range report.Cooldown.Waits {
				if _, carried := bytes[Identity{Name: wait.Name, Version: wait.Version}]; carried && followed(wait.ClearedBy) {
					return true
				}
			}
		}
		for _, root := range report.Socket.Roots {
			if _, carried := bytes[Identity{Name: root.Name, Version: root.Version}]; carried && followed(root.ClearedBy) {
				return true
			}
		}
		return false
	}
	blockSet := map[string]struct{}{}
	for _, severity := range in.Evidence.Policy.BlockSeverities {
		blockSet[severity] = struct{}{}
	}
	needsPublishTime := in.Releases != nil && in.Releases.Policy.CooldownDays > 0
	published := map[Identity]struct{}{}
	if in.Releases != nil {
		for _, reading := range in.Releases.Identities {
			if reading.Status == ReadingRead {
				published[Identity{Name: reading.Name, Version: reading.Version}] = struct{}{}
			}
		}
	}
	hostOfRoot := map[Identity]string{}
	for _, occurrence := range in.Target.Occurrences {
		if occurrence.Public && occurrence.Kind == KindRegistry && !occurrence.covered() {
			hostOfRoot[occurrence.Identity()] = occurrence.Host
		}
	}
	// the findings the operator accepted in this command: an introduced advisory of the adverse class, nothing followed
	// cleared, on bytes the answered root carries
	answeredAdverse := map[Identity]struct{}{}
	for _, answer := range in.Evidence.Answered {
		if answer.Class == ClassAdverseAdvisory {
			answeredAdverse[Identity{Name: answer.Name, Version: answer.Version}] = struct{}{}
		}
	}
	best := map[Identity]string{}
	for _, answer := range in.Evidence.Answered {
		if answer.Token == "" {
			continue
		}
		identity := Identity{Name: answer.Name, Version: answer.Version}
		root, named := roots[identity]
		if !named {
			continue
		}
		// A named root whose Socket reading was rate-limited or unavailable and passed on a command override (not a
		// standing tolerance) never produces a confirmed record (2026-10-13 ruling: never infra-outage or rate-limit
		// command overrides). Where Socket only informs, nobody was asked about any other result either: a record rests on a
		// clear one.
		if (root.Outcome == SocketRateLimited || root.Outcome == SocketUnavailable || in.Socket.Informs && root.Outcome != SocketClear) && !onlyTolerance(root.ClearedBy) {
			continue
		}
		if _, isNew := introduced[identity]; !isNew {
			continue
		}
		host := hostOfRoot[identity]
		if reliesOnFollowed(identity, host) {
			continue
		}
		accepted := func(member Identity, id string) bool {
			if _, answered := answeredAdverse[identity]; !answered {
				return false
			}
			for _, item := range report.Advisories.Introduced {
				if item.ID != id || item.Name != member.Name || item.Class != AdvisoryAdverse || followed(item.ClearedBy) {
					continue
				}
				for _, version := range item.Versions {
					if version == member.Version {
						return true
					}
				}
			}
			return false
		}
		if !rootBytesEligible(in, evidence, blockSet, identity, host, needsPublishTime, published, accepted) {
			continue
		}
		if confirmedTokenRank[answer.Token] > confirmedTokenRank[best[identity]] {
			best[identity] = answer.Token
		}
	}
	for identity, token := range best {
		out = append(out, ConfirmedRecord{Name: identity.Name, Version: identity.Version, Token: token, GateExit: confirmedTokenExit[token]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// ConfirmedClosureRecord is an unnamed dependency (or for a bundled member,
// its covering artifact) whose introduced adverse advisories and/or cooldown
// wait the operator confirmed at the terminal, eligible to be recorded after a
// verified publication as a closure-only confirmation (exported in
// closure_allowances; never a named-install allowance).
type ConfirmedClosureRecord struct {
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Host       string   `json:"host"`
	Advisories []string `json:"advisories"`
	Wait       bool     `json:"wait"`
}

// SkippedClosureRecord records why an otherwise-eligible confirmed unnamed
// dependency could not be recorded for followers (e.g. more than 64 advisories
// or an identifier outside the closure record's grammar); the command still
// succeeds and the gate prints the reason after publication.
type SkippedClosureRecord struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

var closureNamePattern = regexp.MustCompile(`^(@[^/@[:space:][:cntrl:]:]+/)?[^/@[:space:][:cntrl:]:]+$`)
var closureVersionPattern = regexp.MustCompile(`^[0-9][A-Za-z0-9.+_!-]*$`)

// ValidClosureName checks the package name grammar shared by writers and followers.
func ValidClosureName(name string) bool {
	if len(name) == 0 || len(name) > MaxClosureNameLen || name == "." || name == ".." {
		return false
	}
	// ASCII only (every byte 0x21-0x7E): the jq side counts code points and its classes are Unicode, so a name outside ASCII
	// could pass one reading and not the other (ticket 1711, G1). tests/lib/closure_names.jsonl holds both sides to one table.
	for i := 0; i < len(name); i++ {
		if name[i] < 0x21 || name[i] > 0x7e {
			return false
		}
	}
	return closureNamePattern.MatchString(name)
}

// ExactClosureVersion checks the version grammar of a closure confirmation.
func ExactClosureVersion(version string) bool {
	if len(version) == 0 || len(version) > MaxClosureVersionLen || !closureVersionPattern.MatchString(version) {
		return false
	}
	core := version
	if idx := strings.IndexByte(core, '-'); idx >= 0 {
		core = core[:idx]
	}
	if idx := strings.IndexByte(core, '+'); idx >= 0 {
		core = core[:idx]
	}
	for _, part := range strings.Split(core, ".") {
		if part == "x" || part == "X" {
			return false
		}
	}
	return true
}

func hasFollowedAcceptance(kinds []string) bool {
	for _, kind := range kinds {
		if kind == AcceptFollowedGrant || kind == AcceptFollowedInstall ||
			kind == AcceptFollowedOverride || kind == AcceptFollowedClosureOverride || kind == AcceptFollowedClosure {
			return true
		}
	}
	return false
}

// confirmedClosureRecordsFor lists, from the FINAL clear decision, the unnamed
// dependencies the operator confirmed for an introduced adverse advisory, a
// cooldown wait, or both, bound strictly to the advisory identifiers shown at
// the prompt. Named roots belong in confirmedRecordsFor, never here.
func confirmedClosureRecordsFor(report Report, in Input, evidence evidenceIndex) ([]ConfirmedClosureRecord, []SkippedClosureRecord) {
	out := []ConfirmedClosureRecord{}
	skipped := []SkippedClosureRecord{}
	if report.Outcome.Status != "clear" || commandExcluded(report, in) || report.Socket == nil {
		return out, skipped
	}
	// (the Socket document is in the report, so the command's named artifacts are known: see namedRootSet)
	namedRoots := namedRootSet(in)
	introducedKeys := map[ArtifactKey]struct{}{}
	for _, item := range report.Difference.Introduced {
		introducedKeys[item.ArtifactKey] = struct{}{}
	}
	introduced := map[Identity]struct{}{}
	defaultHostOnly := map[Identity]bool{}
	for _, occurrence := range in.Target.Occurrences {
		if occurrence.covered() {
			continue
		}
		identity := occurrence.Identity()
		isDefaultPublic := occurrence.Public && occurrence.Kind == KindRegistry && strings.EqualFold(occurrence.Host, DefaultRegistryHost)
		if prev, seen := defaultHostOnly[identity]; !seen {
			defaultHostOnly[identity] = isDefaultPublic
		} else {
			defaultHostOnly[identity] = prev && isDefaultPublic
		}
		if _, isNew := introducedKeys[occurrence.Key()]; isNew && isDefaultPublic {
			introduced[identity] = struct{}{}
		}
	}
	reliesOnFollowed := func(identity Identity, host string) bool {
		bytes := map[Identity]struct{}{}
		for _, member := range rootBytes(in, identity, host) {
			bytes[member] = struct{}{}
		}
		for _, item := range report.Advisories.Introduced {
			if !hasFollowedAcceptance(item.ClearedBy) {
				continue
			}
			for _, version := range item.Versions {
				if _, carried := bytes[Identity{Name: item.Name, Version: version}]; carried {
					return true
				}
			}
		}
		if report.Cooldown != nil {
			for _, wait := range report.Cooldown.Waits {
				if _, carried := bytes[Identity{Name: wait.Name, Version: wait.Version}]; carried && hasFollowedAcceptance(wait.ClearedBy) {
					return true
				}
			}
		}
		for _, root := range report.Socket.Roots {
			if _, carried := bytes[Identity{Name: root.Name, Version: root.Version}]; carried && hasFollowedAcceptance(root.ClearedBy) {
				return true
			}
		}
		return false
	}
	blockSet := map[string]struct{}{}
	for _, severity := range in.Evidence.Policy.BlockSeverities {
		blockSet[severity] = struct{}{}
	}
	needsPublishTime := in.Releases != nil && in.Releases.Policy.CooldownDays > 0
	published := map[Identity]struct{}{}
	if in.Releases != nil {
		for _, reading := range in.Releases.Identities {
			if reading.Status == ReadingRead {
				published[Identity{Name: reading.Name, Version: reading.Version}] = struct{}{}
			}
		}
	}
	waitedUnfollowed := map[Identity]bool{}
	if report.Cooldown != nil {
		for _, wait := range report.Cooldown.Waits {
			if !hasFollowedAcceptance(wait.ClearedBy) {
				waitedUnfollowed[Identity{Name: wait.Name, Version: wait.Version}] = true
			}
		}
	}
	shownAdvisories := map[Identity]map[string]struct{}{}
	answeredWait := map[Identity]bool{}
	candidates := map[Identity]struct{}{}
	for _, answer := range in.Evidence.Answered {
		if answer.Token == "" {
			continue
		}
		identity := Identity{Name: answer.Name, Version: answer.Version}
		switch answer.Class {
		case ClassAdverseAdvisory:
			candidates[identity] = struct{}{}
			if shownAdvisories[identity] == nil {
				shownAdvisories[identity] = map[string]struct{}{}
			}
			for _, id := range answer.Advisories {
				shownAdvisories[identity][id] = struct{}{}
			}
		case ClassWait:
			candidates[identity] = struct{}{}
			answeredWait[identity] = true
		}
	}
	for identity := range candidates {
		if namedRoots[identity] {
			continue
		}
		if _, isNew := introduced[identity]; !isNew || !defaultHostOnly[identity] {
			continue
		}
		if reliesOnFollowed(identity, DefaultRegistryHost) {
			continue
		}
		shown := shownAdvisories[identity]
		accepted := func(member Identity, id string) bool {
			if _, wasShown := shown[id]; !wasShown {
				return false
			}
			for _, item := range report.Advisories.Introduced {
				if item.ID != id || item.Name != member.Name || item.Class != AdvisoryAdverse || hasFollowedAcceptance(item.ClearedBy) {
					continue
				}
				for _, version := range item.Versions {
					if version == member.Version {
						return true
					}
				}
			}
			return false
		}
		if !rootBytesEligible(in, evidence, blockSet, identity, DefaultRegistryHost, needsPublishTime, published, accepted) {
			continue
		}
		advSet := map[string]struct{}{}
		for _, member := range rootBytes(in, identity, DefaultRegistryHost) {
			for _, hit := range evidence[member].Advisories {
				if !hit.Malware && severityClass(hit.Severity, blockSet) == AdvisoryBelowHigh {
					continue
				}
				if accepted(member, hit.ID) {
					advSet[hit.ID] = struct{}{}
				}
			}
		}
		advisories := sortedIDs(advSet)
		waitConfirmed := answeredWait[identity] && waitedUnfollowed[identity]
		if len(advisories) == 0 && !waitConfirmed {
			continue
		}
		if !ValidClosureName(identity.Name) || !ExactClosureVersion(identity.Version) {
			skipped = append(skipped, SkippedClosureRecord{
				Name: identity.Name, Version: identity.Version,
				Reason: "package name or version outside the closure record's grammar",
			})
			continue
		}
		if len(advisories) > MaxClosureAdvisories {
			skipped = append(skipped, SkippedClosureRecord{
				Name: identity.Name, Version: identity.Version,
				Reason: fmt.Sprintf("more than %d advisories (%d); closure confirmations record at most %d", MaxClosureAdvisories, len(advisories), MaxClosureAdvisories),
			})
			continue
		}
		badAdv := false
		for _, id := range advisories {
			if !ValidClosureAdvisoryID(id) {
				badAdv = true
				break
			}
		}
		if badAdv {
			skipped = append(skipped, SkippedClosureRecord{
				Name: identity.Name, Version: identity.Version,
				Reason: "advisory identifier outside the closure record's grammar",
			})
			continue
		}
		out = append(out, ConfirmedClosureRecord{
			Name:       identity.Name,
			Version:    identity.Version,
			Host:       DefaultRegistryHost,
			Advisories: advisories,
			Wait:       waitConfirmed,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	sort.Slice(skipped, func(i, j int) bool {
		if skipped[i].Name != skipped[j].Name {
			return skipped[i].Name < skipped[j].Name
		}
		return skipped[i].Version < skipped[j].Version
	})
	return out, skipped
}
