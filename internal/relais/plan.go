package relais

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
)

// Incomplete keeps the response clock running when a local observation or
// signed snapshot cannot be obtained. It never fabricates a comparison.
func Incomplete(policy Policy, now time.Time, reason string) (Report, error) {
	return IncompleteWithBlock(policy, now, reason, false)
}

// IncompleteWithBlock keeps a local denial visible even if the remaining
// evidence could not be bound. It never credits a missing installation.
func IncompleteWithBlock(policy Policy, now time.Time, reason string, localBlock bool) (Report, error) {
	pol, err := validatePolicy(policy)
	if err != nil {
		return Report{}, err
	}
	if now.IsZero() || reason == "" {
		return Report{}, fmt.Errorf("missing clock or evidence gap")
	}
	p := planner{pol: pol, now: now.UTC().Truncate(time.Second), gaps: []string{reason}}
	if localBlock {
		p.blocks = append(p.blocks, "blocklist_match_in_evidence")
	}
	return p.report(), nil
}

// Plan builds a deterministic, observation-only response plan. It returns an
// error only for invalid caller input: an invalid Policy, a zero Now, a Delta
// of another contract version, or Evidence that fails cidelta's strict
// validation. Every evidence problem that can occur in practice (unbound,
// stale, future, incomplete, ambiguous, harmful) yields a Report with an
// explicit status and reasons instead.
func Plan(in Input) (Report, error) {
	pol, err := validatePolicy(in.Policy)
	if err != nil {
		return Report{}, err
	}
	if in.Now.IsZero() {
		return Report{}, fmt.Errorf("now is required")
	}
	if in.Delta.SchemaVersion != cidelta.SchemaVersion || in.Delta.Mode != "observer" {
		return Report{}, fmt.Errorf("delta: unsupported ci-delta report (schema_version %d, mode %q)", in.Delta.SchemaVersion, in.Delta.Mode)
	}
	ev, err := revalidateEvidence(in.Evidence)
	if err != nil {
		return Report{}, err
	}

	p := &planner{
		pol:            pol,
		now:            in.Now.UTC().Truncate(time.Second),
		delta:          in.Delta,
		presence:       in.Presence,
		gaps:           append([]string(nil), in.LocalGaps...),
		ev:             ev,
		idx:            make(map[identity]*cidelta.IdentityReading, len(ev.Identities)),
		ac:             newAliasClasses(),
		socketDisabled: in.SocketDisabled,
	}
	for i := range ev.Identities {
		r := &ev.Identities[i]
		p.idx[identity{r.Name, r.Version}] = r
		for _, hit := range r.Advisories() {
			p.ac.addHit(hit)
		}
	}
	if in.LocalBlock {
		p.blocks = append(p.blocks, "blocklist_match_in_evidence")
	}
	p.bindEvidence()
	p.scanMalice()
	p.evaluateChanges()
	return p.report(), nil
}

// revalidateEvidence runs the evidence through cidelta's strict parser so
// that a hand-built value gets exactly the checks a parsed document gets.
func revalidateEvidence(ev cidelta.Evidence) (cidelta.Evidence, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return cidelta.Evidence{}, fmt.Errorf("evidence: %w", err)
	}
	return cidelta.ParseEvidence(raw)
}

type identity struct{ name, version string }

type rowState struct {
	row     cidelta.IntroducedRow
	change  *Change
	target  bool
	gaps    []string
	harmful []string
	pub     *time.Time
	due     *time.Time
}

type planner struct {
	pol            policy
	now            time.Time
	delta          cidelta.Report
	presence       *cidelta.Presence
	ev             cidelta.Evidence
	idx            map[identity]*cidelta.IdentityReading
	ac             *aliasClasses
	gaps           []string // report-level evidence gaps
	blocks         []string // report-level malice signals
	rows           []*rowState
	socketDisabled bool
	omissions      []string
}

func (p *planner) key(name, version string) identity {
	if canon, ok := canonicalName(p.ev.Ecosystem, name); ok {
		name = canon
	}
	return identity{name, version}
}

// bindEvidence checks that the delta, the evidence, the policy and the clock
// describe one fresh observation over one common advisory snapshot.
func (p *planner) bindEvidence() {
	d, ev := p.delta, p.ev
	gap := func(r string) { p.gaps = append(p.gaps, r) }
	// A source mutation in a locked but omitted package has no deployed
	// row. Its full-lock finding still applies to every proposal.
	for _, r := range d.Reasons {
		if strings.HasPrefix(r, "same_version_") && harmfulRowReasons[r] {
			p.blocks = append(p.blocks, r)
		}
	}

	skip := p.socketDisabled && d.Status == cidelta.StatusUnmeasured &&
		len(d.Reasons) == 1 && d.Reasons[0] == "signal_skipped:socket"
	if d.Status != cidelta.StatusObserved && !skip {
		gap("delta_unmeasured")
		for _, r := range d.Reasons {
			gap("delta:" + r)
		}
	}
	if d.Evidence.Status != cidelta.EvidenceStatusBound {
		gap("delta_evidence_not_bound")
	}
	if ev.AdvisorySnapshot.BaseID != ev.AdvisorySnapshot.HeadID {
		gap("advisory_snapshot_not_common")
	}
	if snap := d.Evidence.AdvisorySnapshot; snap == nil || !snap.Comparable {
		gap("advisory_snapshot_not_common")
	} else if snap.BaseID != ev.AdvisorySnapshot.BaseID || snap.HeadID != ev.AdvisorySnapshot.HeadID || snap.CapturedAt != ev.AdvisorySnapshot.CapturedAt {
		gap("advisory_snapshot_mismatch")
	}
	if prod := d.Evidence.Producer; prod == nil || *prod != ev.Producer {
		gap("evidence_producer_mismatch")
	}
	if d.BaseSHA256 != ev.BaseSHA256 {
		gap("evidence_base_sha256_mismatch")
	}
	if d.HeadSHA256 != ev.HeadSHA256 {
		gap("evidence_head_sha256_mismatch")
	}
	if d.EvaluatedAt != ev.EvaluatedAt {
		gap("evidence_evaluated_at_mismatch")
	}
	if d.Ecosystem != ev.Ecosystem {
		gap("evidence_ecosystem_mismatch")
	}
	if p.pol.Ecosystem != ev.Ecosystem {
		gap("policy_ecosystem_mismatch")
	}

	evalAt, _ := cidelta.ParseUTCInstant(ev.EvaluatedAt)
	capturedAt, _ := cidelta.ParseUTCInstant(ev.AdvisorySnapshot.CapturedAt)
	switch {
	case evalAt.After(p.now):
		gap("evidence_from_future")
	case p.now.Sub(evalAt) > MaxEvidenceAge:
		gap("stale_evidence")
	}
	switch {
	case capturedAt.After(evalAt):
		gap("advisory_snapshot_after_evaluation")
	case p.now.Sub(capturedAt) > MaxEvidenceAge:
		gap("stale_advisory_snapshot")
	}

	if p.presence != nil {
		for _, side := range []map[projectlane.Identity]bool{p.presence.Base, p.presence.Head} {
			if side == nil {
				gap("missing_deployment_membership")
			}
			for id, present := range side {
				if present && p.idx[p.key(id.Name, id.Version)] == nil {
					gap("unbound_deployment_identity")
				}
			}
		}
	}
	paths := make(map[string]struct{}, len(d.Introduced))
	for _, row := range d.Introduced {
		if p.presence != nil {
			if !p.presence.Head[projectlane.Identity{Name: row.Name, Version: row.Version}] {
				gap("unbound_candidate_occurrence")
			}
			if row.Previous != nil {
				previous := row.Name
				if row.PreviousName != "" {
					previous = row.PreviousName
				}
				if !p.presence.Base[projectlane.Identity{Name: previous, Version: *row.Previous}] {
					gap("unbound_baseline_occurrence")
				}
			}
		}
		if _, dup := paths[row.Path]; dup {
			gap("duplicate_change_path")
		}
		paths[row.Path] = struct{}{}
	}
}

// scanMalice looks at every identity of the evidence, changed or resident.
func (p *planner) scanMalice() {
	for i := range p.ev.Identities {
		r := &p.ev.Identities[i]
		for _, hit := range r.Advisories() {
			if hit.Malware {
				p.blocks = append(p.blocks, "malware_in_evidence")
			}
		}
		if r.Signals.Blocklist.Matched {
			p.blocks = append(p.blocks, "blocklist_match_in_evidence")
		}
		s := r.Signals
		if contains(s.Socket.Reasons, cidelta.SocketKnownMalware) {
			p.blocks = append(p.blocks, "socket_known_malware")
		}
		if s.Socket.Status == cidelta.CoverageSkipped && p.socketDisabled {
			p.omissions = append(p.omissions, "socket_skipped_by_both_policies")
		} else if s.Socket.Status != cidelta.CoverageComplete {
			p.gaps = append(p.gaps, "socket_coverage_gap")
		}
		if !r.AdvisoriesComplete() || s.Blocklist.Status != cidelta.CoverageComplete {
			p.gaps = append(p.gaps, "evidence_coverage_gap")
		}
	}
	p.blocks = sortedUnique(p.blocks)
}

var harmfulRowReasons = map[string]bool{
	"malware_advisory":                          true,
	"blocklist_matched":                         true,
	"socket_adverse":                            true,
	"same_version_source_changed":               true,
	"same_version_integrity_changed":            true,
	"same_version_source_and_integrity_changed": true,
}

func (p *planner) evaluateChanges() {
	for _, row := range p.delta.Introduced {
		rs := &rowState{row: row}
		c := &Change{
			Name:                 row.Name,
			Path:                 row.Path,
			Previous:             copyString(row.Previous),
			Version:              row.Version,
			ChangeReason:         row.ChangeReason,
			Role:                 RoleOther,
			Finding:              row.Finding,
			AgeException:         ExceptionNotApplicable,
			ScriptReview:         ScriptReviewNone,
			IntroducedAdvisories: []string{},
			Reasons:              []string{},
		}
		rs.change = c
		rs.target = p.isTarget(row)
		if rs.target {
			c.Role = RoleTarget
		}

		skipped := p.socketDisabled && row.Coverage[cidelta.SignalSocket] == cidelta.CoverageSkipped
		if row.Finding == cidelta.FindingUnmeasured && !skipped {
			rs.gaps = append(rs.gaps, "change_unmeasured")
		}
		for _, sig := range cidelta.AllSignals {
			if sig == cidelta.SignalSocket && skipped {
				c.Reasons = append(c.Reasons, "socket_skipped_by_both_policies")
				continue
			}
			if st := row.Coverage[sig]; st != cidelta.CoverageComplete {
				if st == "" {
					st = cidelta.CoverageMissing
				}
				rs.gaps = append(rs.gaps, "signal_"+st+":"+sig)
			}
		}
		if row.SourceStatus != cidelta.SourceSafe {
			rs.gaps = append(rs.gaps, "source_not_verified")
		}
		if row.Integrity == "" {
			rs.gaps = append(rs.gaps, "missing_integrity")
		}
		if row.Previous != nil {
			prevName := row.Name
			if row.PreviousName != "" {
				prevName = row.PreviousName
			}
			if p.idx[p.key(prevName, *row.Previous)] == nil {
				rs.gaps = append(rs.gaps, "baseline_identity_missing_from_evidence")
			}
		}

		reading := p.idx[p.key(row.Name, row.Version)]
		if reading == nil {
			rs.gaps = append(rs.gaps, "identity_missing_from_evidence")
		} else {
			p.publication(rs, reading)
			if skipped && reading.Signals.Socket.Status != cidelta.CoverageSkipped {
				rs.gaps = append(rs.gaps, "socket_coverage_mismatch")
			}
			if reading.Signals.Socket.Finding == cidelta.SocketFindingAdverse {
				rs.harmful = append(rs.harmful, "socket_adverse")
			}
			// The delta must account for every advisory the evidence
			// holds against the candidate.
			for _, hit := range reading.Advisories() {
				root, _ := p.ac.classOf(hit.ID)
				if !p.anyInClass(row.IntroducedAdvisories, root) && !p.anyInClass(row.RemainingAdvisories, root) {
					rs.gaps = append(rs.gaps, "delta_advisories_mismatch")
				}
			}
		}

		for _, r := range row.FindingReasons {
			if harmfulRowReasons[r] {
				rs.harmful = append(rs.harmful, r)
			}
		}
		for _, id := range row.IntroducedAdvisories {
			c.IntroducedAdvisories = append(c.IntroducedAdvisories, id)
			if harmfulSeverity(p.severity(reading, id)) {
				rs.harmful = append(rs.harmful, "introduced_harmful_advisory")
			} else {
				c.Reasons = append(c.Reasons, "introduced_below_high_advisory")
			}
		}
		if contains(p.pol.scripts, p.key(row.Name, "").name) {
			c.ScriptReview = ScriptReviewRequired
			c.Reasons = append(c.Reasons, "script_review_required")
		}
		rs.gaps = sortedUnique(rs.gaps)
		rs.harmful = sortedUnique(rs.harmful)
		p.rows = append(p.rows, rs)
	}
}

func (p *planner) publication(rs *rowState, reading *cidelta.IdentityReading) {
	row := rs.row
	if reading.PublishedAt == nil {
		rs.gaps = append(rs.gaps, "missing_published_at")
		return
	}
	if row.PublishedAt == nil || *row.PublishedAt != *reading.PublishedAt {
		rs.gaps = append(rs.gaps, "published_at_mismatch")
		return
	}
	pub, _ := cidelta.ParseUTCInstant(*reading.PublishedAt)
	if pub.After(p.now) {
		rs.gaps = append(rs.gaps, "published_at_in_future")
		return
	}
	due := pub.Add(time.Duration(p.pol.CooldownDays) * 24 * time.Hour)
	rs.pub, rs.due = &pub, &due
	rs.change.PublishedAt = copyString(reading.PublishedAt)
	rs.change.ReleaseAgeDueAt = timeString(due)
	wait := int64(0)
	if due.After(p.now) {
		wait = int64(due.Sub(p.now) / time.Second)
	}
	rs.change.WaitSeconds = &wait
}

// isTarget matches the scoped replacement Name@From -> Name@To.
func (p *planner) isTarget(row cidelta.IntroducedRow) bool {
	if p.pol.name == "" || p.pol.To == "" || row.PreviousName != "" || row.Previous == nil {
		return false
	}
	return p.key(row.Name, "").name == p.pol.name && row.Version == p.pol.To && *row.Previous == p.pol.From
}

func (p *planner) severity(reading *cidelta.IdentityReading, id string) string {
	root, ok := p.ac.classOf(id)
	if reading == nil || !ok {
		return projectlane.SeverityUnknown
	}
	rank := map[string]int{
		projectlane.SeverityLow: 1, projectlane.SeverityModerate: 2,
		projectlane.SeverityHigh: 3, projectlane.SeverityUnknown: 4, projectlane.SeverityCritical: 5,
	}
	best := ""
	for _, hit := range reading.Advisories() {
		if r, _ := p.ac.classOf(hit.ID); r == root && rank[hit.Severity] > rank[best] {
			best = hit.Severity
		}
	}
	if best == "" {
		return projectlane.SeverityUnknown
	}
	return best
}

// harmfulSeverity follows the 2026-10-12 ruling: below high informs, high,
// critical and an unreadable severity do not.
func harmfulSeverity(s string) bool {
	return s != projectlane.SeverityModerate && s != projectlane.SeverityLow
}

func (p *planner) report() Report {
	timing := p.timing()
	target := p.target()
	if target.Status == TargetPresent && p.pol.Advisory != "" {
		if _, known := p.ac.classOf(p.pol.Advisory); !known {
			p.gaps = append(p.gaps, "advisory_not_observed")
		}
	}
	exception := p.exception(target, timing)
	p.finishChanges(timing, exception)
	prepared := p.prepared(target, timing)
	effective := p.effective(target, timing)
	mitigation := p.mitigation(target, timing, prepared, effective)

	rep := Report{
		SchemaVersion: SchemaVersion,
		Mode:          "observer",
		Authority:     "none",
		Enforcement:   "exempt",
		Tier:          p.pol.Tier,
		EvaluatedAt:   formatTime(p.now),
		Status:        prepared.Status,
		State:         StateOpen,
		Target:        target,
		Timing:        timing,
		Exception:     exception,
		Prepared:      prepared,
		Effective:     effective,
		Mitigation:    mitigation,
		Changes:       []Change{},
		ScriptReviews: append([]string{}, p.pol.scripts...),
	}
	if p.pol.Enforce {
		rep.Enforcement = "enforce"
	}
	if effective.Status == EffectiveVerified {
		rep.Status, rep.State = StatusEffective, StateClosed
	}
	reasons := append(append([]string{}, p.blocks...), p.gaps...)
	reasons = append(reasons, p.omissions...)
	reasons = append(reasons, prepared.Reasons...)
	rep.Reasons = sortedUnique(reasons)
	for _, rs := range p.rows {
		rep.Changes = append(rep.Changes, *rs.change)
	}
	return rep
}

func (p *planner) timing() Timing {
	t := Timing{
		Phase:        PhaseRoutine,
		CooldownDays: p.pol.CooldownDays,
		ExposureAt:   optionalString(p.pol.ExposureAt),
		AnnouncedFor: optionalString(p.pol.AnnouncedFor),
		DisclosedAt:  optionalString(p.pol.DisclosedAt),
		Reasons:      []string{},
	}
	switch p.pol.Tier {
	case TierEmergency:
		t.Phase = PhaseRespond
		t.StartedAt = timeString(*p.pol.exposureAt)
		t.Deadline = timeString(p.pol.exposureAt.Add(EmergencyCeiling))
		if p.pol.exposureAt.After(p.now) {
			p.gaps = append(p.gaps, "exposure_at_in_future")
		}
		if p.now.After(p.pol.exposureAt.Add(EmergencyCeiling)) {
			t.Reasons = append(t.Reasons, "deadline_passed")
		}
	case TierImmediate:
		t.Phase = PhasePrepare
		disclosed, announced := p.pol.disclosedAt, p.pol.announcedFor
		switch {
		case disclosed != nil && disclosed.After(p.now):
			p.gaps = append(p.gaps, "disclosed_at_in_future")
		case disclosed != nil:
			t.Phase = PhaseRespond
			t.StartedAt = timeString(*disclosed)
			switch {
			case announced == nil:
				t.Reasons = append(t.Reasons, "unscheduled_disclosure")
			case disclosed.Before(*announced):
				t.Reasons = append(t.Reasons, "disclosed_before_announcement")
			case disclosed.After(*announced):
				t.Reasons = append(t.Reasons, "disclosed_after_announcement")
			}
		}
		if t.Phase == PhasePrepare {
			t.Reasons = append(t.Reasons, "awaiting_public_disclosure")
			if announced != nil && !announced.After(p.now) {
				t.Reasons = append(t.Reasons, "announced_time_passed_without_disclosure")
			}
		}
	}
	t.Reasons = sortedUnique(t.Reasons)
	return t
}

func (p *planner) target() Target {
	t := Target{
		Status:    TargetNone,
		Ecosystem: p.pol.Ecosystem,
		Name:      p.pol.Name,
		From:      p.pol.From,
		To:        p.pol.To,
		Advisory:  p.pol.Advisory,
		Paths:     []string{},
	}
	switch {
	case p.pol.name == "":
	case p.pol.To == "":
		t.Status = TargetAbsent
	default:
		t.Status = TargetNotInDelta
		for _, rs := range p.rows {
			if rs.target {
				t.Status = TargetPresent
				t.Paths = append(t.Paths, rs.row.Path)
			}
		}
	}
	return t
}

// exception decides whether the scoped replacement may skip its release
// age. It applies only outside the routine tier, only to the replacement of
// the same affected identity at the same place, and only when the scoped
// advisory is gone from the whole graph on complete, fresh evidence with no
// harmful finding anywhere.
func (p *planner) exception(target Target, timing Timing) Exception {
	ex := Exception{Status: ExceptionNotApplicable, Covers: []string{}, Reasons: []string{}}
	switch {
	case p.pol.Tier == TierRoutine:
		ex.Reasons = []string{"routine_tier"}
		return ex
	case target.Status == TargetAbsent:
		ex.Reasons = []string{"no_fix_candidate"}
		return ex
	case target.Status == TargetNotInDelta:
		ex.Reasons = []string{"candidate_not_in_delta"}
		return ex
	}

	var reasons []string
	add := func(r string) { reasons = append(reasons, r) }
	if p.pol.Enforce {
		add("security_fix_cooldown_enforced")
	}
	if len(p.gaps) > 0 {
		add("evidence_incomplete")
	}
	if len(p.blocks) > 0 {
		add("harmful_finding_present")
	}
	for i := range p.ev.Identities {
		s := p.ev.Identities[i].Signals
		if !p.ev.Identities[i].AdvisoriesComplete() || s.Blocklist.Status != cidelta.CoverageComplete {
			add("evidence_coverage_gap")
		}
	}

	reasons = append(reasons, p.removalGaps()...)
	for _, rs := range p.rows {
		if len(rs.harmful) > 0 {
			add("harmful_finding_present")
		}
		if !rs.target {
			continue
		}
		if len(rs.gaps) > 0 {
			add("target_unmeasured")
		}
		ex.Covers = append(ex.Covers, rs.row.Path)
	}

	ex.Reasons = sortedUnique(reasons)
	switch {
	case len(ex.Reasons) > 0:
		ex.Status = ExceptionIneligible
		ex.Covers = []string{}
	case timing.Phase == PhasePrepare:
		ex.Status = ExceptionPendingDisclosure
	default:
		ex.Status = ExceptionEligible
	}
	return ex
}

// removalGaps lists why the delta does not prove that the scoped advisory is
// removed by replacing the same affected identity at the same place, with no
// other occurrence or alias still affected. Empty means proven.
func (p *planner) removalGaps() []string {
	var reasons []string
	add := func(r string) { reasons = append(reasons, r) }
	root, known := p.ac.classOf(p.pol.Advisory)
	if !known {
		add("advisory_not_observed")
	}
	from := p.idx[identity{p.pol.name, p.pol.From}]
	to := p.idx[identity{p.pol.name, p.pol.To}]
	switch {
	case from == nil:
		add("baseline_identity_missing_from_evidence")
	case known && !p.carries(from, root):
		add("baseline_not_affected")
	}
	if to != nil && known && p.carries(to, root) {
		add("candidate_still_affected")
	}

	for _, rs := range p.rows {
		if !rs.target {
			continue
		}
		if rs.row.ChangeReason != cidelta.ChangeVersion || rs.row.PreviousPath != "" {
			add("not_same_place_replacement")
		}
		if contains(rs.row.FindingReasons, "other_occurrence_still_affected") {
			add("other_occurrence_still_affected")
		}
		if known && !p.anyInClass(rs.row.Fixed, root) {
			add("advisory_not_removed")
		}
	}
	if known && p.remainsElsewhere(root) {
		add("advisory_remains_elsewhere")
	}
	return sortedUnique(reasons)
}

// remainsElsewhere reports whether an identity that stays in the graph,
// other than the candidate, still carries the scoped advisory. Identities
// that only appear as a previous version or a removed row left the graph
// (cidelta.Fixed already checks every remaining copy of the same name).
func (p *planner) remainsElsewhere(root string) bool {
	candidate := identity{p.pol.name, p.pol.To}
	if p.presence != nil {
		for id, present := range p.presence.Head {
			key := p.key(id.Name, id.Version)
			if r := p.idx[key]; present && key != candidate && r != nil && p.carries(r, root) {
				return true
			}
		}
		return false
	}
	head := map[identity]bool{}
	gone := map[identity]bool{}
	for _, row := range p.delta.Introduced {
		head[p.key(row.Name, row.Version)] = true
		if row.Previous != nil {
			prev := row.Name
			if row.PreviousName != "" {
				prev = row.PreviousName
			}
			gone[p.key(prev, *row.Previous)] = true
		}
	}
	for _, row := range p.delta.Removed {
		gone[p.key(row.Name, row.Version)] = true
	}
	for i := range p.ev.Identities {
		r := &p.ev.Identities[i]
		id := identity{r.Name, r.Version}
		if id == candidate || (gone[id] && !head[id]) {
			continue
		}
		if p.carries(r, root) {
			return true
		}
	}
	return false
}

func (p *planner) carries(r *cidelta.IdentityReading, root string) bool {
	for _, hit := range r.Advisories() {
		if c, _ := p.ac.classOf(hit.ID); c == root {
			return true
		}
	}
	return false
}

func (p *planner) anyInClass(ids []string, root string) bool {
	for _, id := range ids {
		if c, ok := p.ac.classOf(id); ok && c == root {
			return true
		}
	}
	return false
}

func (p *planner) finishChanges(timing Timing, ex Exception) {
	for _, rs := range p.rows {
		c := rs.change
		if rs.target {
			switch ex.Status {
			case ExceptionEligible:
				if rs.due != nil && rs.due.After(p.now) {
					c.AgeException = ExceptionApplied
				}
			case ExceptionPendingDisclosure, ExceptionIneligible:
				c.AgeException = ex.Status
			}
		}
		switch {
		case len(rs.harmful) > 0:
			c.Status, c.Action = StatusBlocked, ActionHold
		case len(p.blocks) > 0:
			c.Status, c.Action = StatusBlocked, ActionHold
			c.Reasons = append(c.Reasons, "malice_elsewhere_in_evidence")
		case len(rs.gaps) > 0:
			c.Status, c.Action = ChangeUnmeasured, ActionInvestigate
		case len(p.gaps) > 0:
			c.Status, c.Action = ChangeUnmeasured, ActionInvestigate
			c.Reasons = append(c.Reasons, "report_evidence_incomplete")
		case timing.Phase == PhasePrepare && (rs.target || !rs.due.After(p.now)):
			c.Status, c.Action = StatusPreparing, ActionPrepare
		case c.AgeException == ExceptionApplied:
			c.Status, c.Action = StatusReady, ActionProceed
			c.NotBefore = copyString(timing.StartedAt)
		case rs.due.After(p.now):
			c.Status, c.Action = StatusWaiting, ActionWait
			c.NotBefore = timeString(*rs.due)
		default:
			c.Status, c.Action = StatusReady, ActionProceed
			c.NotBefore = timeString(*rs.due)
		}
		if c.ScriptReview == ScriptReviewRequired && c.Status == StatusReady {
			c.Status, c.Action = StatusNeedsReview, ActionReviewScripts
		}
		c.Reasons = sortedUnique(append(append(append([]string{}, c.Reasons...), rs.harmful...), rs.gaps...))
	}
}

// prepared summarizes the whole delta. A script review stays listed under
// every status, and also when the script belongs to an unchanged package.
func (p *planner) prepared(target Target, timing Timing) Prepared {
	pr := Prepared{Reasons: []string{}}
	var missingFix []string
	if target.Status == TargetPresent && p.pol.Advisory != "" {
		missingFix = p.removalGaps()
	}
	if len(p.pol.scripts) > 0 {
		pr.Reasons = append(pr.Reasons, "script_review_required")
	}
	count := map[string]int{}
	var latest *time.Time
	for _, rs := range p.rows {
		count[rs.change.Status]++
		if rs.change.NotBefore != nil {
			t, _ := cidelta.ParseUTCInstant(*rs.change.NotBefore)
			if latest == nil || t.After(*latest) {
				latest = &t
			}
		}
	}
	switch {
	case len(p.blocks) > 0 || count[StatusBlocked] > 0:
		pr.Status = StatusBlocked
		pr.Reasons = append(pr.Reasons, p.blocks...)
		if count[StatusBlocked] > 0 {
			pr.Reasons = append(pr.Reasons, "change_blocked")
		}
	case len(p.gaps) > 0 || count[ChangeUnmeasured] > 0:
		pr.Status = StatusIncomplete
		pr.Reasons = append(pr.Reasons, p.gaps...)
		if count[ChangeUnmeasured] > 0 {
			pr.Reasons = append(pr.Reasons, "change_unmeasured")
		}
	case target.Status == TargetAbsent:
		pr.Status = StatusUnavailable
		pr.Reasons = append(pr.Reasons, "no_fix_candidate")
	case target.Status == TargetNotInDelta:
		pr.Status = StatusUnavailable
		pr.Reasons = append(pr.Reasons, "candidate_not_in_delta")
	case timing.Phase == PhasePrepare:
		pr.Status = StatusPreparing
		pr.Reasons = append(pr.Reasons, "awaiting_public_disclosure")
	case len(missingFix) > 0:
		// Elapsed release age can make an update routine. It cannot turn a
		// still-affected version into a proposed remediation.
		pr.Status = StatusUnavailable
		pr.Reasons = append(pr.Reasons, missingFix...)
	case count[StatusWaiting] > 0:
		pr.Status = StatusWaiting
		pr.Reasons = append(pr.Reasons, "release_age_pending")
	case len(p.pol.scripts) > 0:
		pr.Status = StatusNeedsReview
	default:
		pr.Status = StatusReady
	}
	if len(p.rows) == 0 && p.delta.SchemaVersion == cidelta.SchemaVersion && pr.Status != StatusIncomplete {
		pr.Reasons = append(pr.Reasons, "no_changes")
	}
	switch pr.Status {
	case StatusWaiting, StatusNeedsReview, StatusReady:
		if latest != nil {
			pr.NotBefore = timeString(*latest)
		}
	}
	pr.Reasons = sortedUnique(pr.Reasons)
	return pr
}

// effective marks the fix verified only from a trusted in-service
// observation of the exact candidate, made after the response started, whose
// evidence is complete, clean and proves the scoped advisory removed.
func (p *planner) effective(target Target, timing Timing) Effective {
	ef := Effective{Status: EffectiveUnverified, ObservedVersion: p.pol.ObservedVersion, Reasons: []string{}}
	verified := p.pol.verifiedAt
	if verified != nil {
		ef.VerifiedAt = timeString(*verified)
	}
	result := func(status string, reasons ...string) Effective {
		ef.Status, ef.Reasons = status, sortedUnique(reasons)
		return ef
	}
	switch {
	case target.Status == TargetNone:
		return result(EffectiveNotApplicable, "no_target")
	case target.Status == TargetAbsent:
		return result(EffectiveNotApplicable, "no_fix_candidate")
	case verified == nil:
		return result(EffectiveUnverified, "no_service_observation")
	case p.pol.ObservedVersion != p.pol.To:
		return result(EffectiveMismatch, "observed_version_mismatch")
	case verified.After(p.now):
		return result(EffectiveUnverified, "verified_at_in_future")
	case target.Status != TargetPresent:
		return result(EffectiveUnverified, "candidate_not_in_delta")
	case len(p.blocks) > 0:
		return result(EffectiveRejected, "fix_blocked")
	}

	var gaps, notes []string
	for _, rs := range p.rows {
		if len(rs.harmful) > 0 {
			return result(EffectiveRejected, "fix_blocked")
		}
		if len(rs.gaps) > 0 {
			gaps = append(gaps, "fix_evidence_incomplete")
		}
		if !rs.target {
			continue
		}
		if rs.pub != nil && verified.Before(*rs.pub) {
			gaps = append(gaps, "verified_before_publication")
		}
		if rs.change.Status == StatusWaiting {
			notes = append(notes, "deployed_before_not_before")
		}
	}
	if len(p.gaps) > 0 {
		gaps = append(gaps, "fix_evidence_incomplete")
	}
	if p.pol.Advisory != "" {
		gaps = append(gaps, p.removalGaps()...)
	}
	switch p.pol.Tier {
	case TierEmergency:
		if verified.Before(*p.pol.exposureAt) {
			gaps = append(gaps, "verified_before_response")
		}
		if verified.After(p.pol.exposureAt.Add(EmergencyCeiling)) {
			notes = append(notes, "verified_after_deadline")
		}
	case TierImmediate:
		if timing.Phase == PhasePrepare {
			gaps = append(gaps, "awaiting_public_disclosure")
		} else if verified.Before(*p.pol.disclosedAt) {
			gaps = append(gaps, "verified_before_response")
		}
	}
	if len(gaps) > 0 {
		return result(EffectiveUnverified, gaps...)
	}
	return result(EffectiveVerified, notes...)
}

// Deployment scope and audit coverage decide whether a missing target
// rules out exposure. An independent script review or a proposed update
// does not change the baseline. An unknown advisory or any evidence gap
// other than the absent target leaves mitigation active.
func (p *planner) confirmedAbsence() bool {
	if p.presence == nil || p.presence.Base[projectlane.Identity{Name: p.pol.name, Version: p.pol.From}] || !contains(p.gaps, "target_not_installed") {
		return false
	}
	if _, known := p.ac.classOf(p.pol.Advisory); !known {
		return false
	}
	for _, gap := range p.gaps {
		if gap != "target_not_installed" && gap != "target_not_in_deployment" {
			return false
		}
	}
	for _, row := range p.rows {
		if len(row.gaps) != 0 {
			return false
		}
	}
	return true
}

func (p *planner) mitigation(target Target, timing Timing, pr Prepared, ef Effective) Mitigation {
	m := Mitigation{Status: MitigationNotNeeded, Reasons: []string{}}
	switch {
	case p.pol.Tier == TierRoutine:
		m.Status, m.Reasons = MitigationNotApplicable, []string{"routine_tier"}
		return m
	case ef.Status == EffectiveVerified:
		m.Reasons = []string{"fix_effective"}
		return m
	case timing.Phase == PhasePrepare:
		m.Status, m.Reasons = MitigationPrepare, []string{"awaiting_public_disclosure"}
		return m
	}
	switch pr.Status {
	case StatusBlocked:
		m.Reasons = append(m.Reasons, "fix_blocked")
	case StatusIncomplete:
		m.Reasons = append(m.Reasons, "fix_not_verifiable")
	}
	unaffected := ""
	if pr.Status == StatusUnavailable && contains(pr.Reasons, "baseline_not_affected") {
		unaffected = "baseline_not_affected"
	}
	if pr.Status == StatusIncomplete && p.confirmedAbsence() {
		unaffected = "target_not_installed"
	}
	if unaffected != "" {
		// The named predecessor is only one part of the deployment. Check
		// both inventories here. A proposed removal is not a verified removal
		// in service, and one removed copy can have a resident sibling.
		root, known := p.ac.classOf(p.pol.Advisory)
		candidate := identity{p.pol.name, p.pol.To}
		other := false
		for id, reading := range p.idx {
			if p.presence != nil && !p.presence.Base[projectlane.Identity{Name: id.name, Version: id.version}] {
				continue
			}
			if (p.presence != nil || id != candidate) && known && p.carries(reading, root) {
				other = true
				break
			}
		}
		if !other {
			m.Status, m.Reasons = MitigationNotApplicable, []string{unaffected}
			return m
		}
		m.Reasons = append(m.Reasons, "verify_other_exposure")
	}
	if target.Status != TargetPresent || pr.Status == StatusUnavailable {
		m.Reasons = append(m.Reasons, "fix_unavailable")
	}
	if p.pol.Tier == TierImmediate && (pr.Status == StatusWaiting || pr.Status == StatusNeedsReview) {
		m.Reasons = append(m.Reasons, "fix_not_immediate")
	}
	if p.pol.Tier == TierEmergency {
		deadline := p.pol.exposureAt.Add(EmergencyCeiling)
		if p.now.After(deadline) {
			m.Reasons = append(m.Reasons, "deadline_passed")
		}
		if pr.NotBefore != nil {
			if nb, _ := cidelta.ParseUTCInstant(*pr.NotBefore); nb.After(deadline) {
				m.Reasons = append(m.Reasons, "fix_not_before_deadline")
			}
		}
	}
	if len(m.Reasons) > 0 {
		m.Status = MitigationRecommended
		m.Reasons = sortedUnique(m.Reasons)
	}
	return m
}

// --- advisory alias classes ------------------------------------------------

type aliasClasses struct{ parent map[string]string }

func newAliasClasses() *aliasClasses { return &aliasClasses{parent: map[string]string{}} }

func (a *aliasClasses) add(id string) string {
	k := strings.ToUpper(id)
	if _, ok := a.parent[k]; !ok {
		a.parent[k] = k
	}
	return k
}

func (a *aliasClasses) find(k string) string {
	for a.parent[k] != k {
		a.parent[k] = a.parent[a.parent[k]]
		k = a.parent[k]
	}
	return k
}

func (a *aliasClasses) addHit(hit cidelta.AdvisoryHit) {
	root := a.find(a.add(hit.ID))
	for _, alias := range hit.Aliases {
		other := a.find(a.add(alias))
		if other == root {
			continue
		}
		if other < root {
			a.parent[root], root = other, other
		} else {
			a.parent[other] = root
		}
	}
}

func (a *aliasClasses) classOf(id string) (string, bool) {
	k := strings.ToUpper(id)
	if _, ok := a.parent[k]; !ok {
		return "", false
	}
	return a.find(k), true
}

// --- small helpers ---------------------------------------------------------

func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

func timeString(t time.Time) *string { s := formatTime(t); return &s }

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func copyString(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func sortedUnique(items []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
