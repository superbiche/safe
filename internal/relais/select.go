package relais

import (
	"errors"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
)

// NeedsDelta is the furthest a release can get before resolution. It does
// not waive a cooldown or make any claim about the future dependency graph.
const NeedsDelta = "needs_delta"

type Screening struct {
	Status         string   `json:"status"`
	Reasons        []string `json:"reasons"`
	NormalAgeAt    string   `json:"normal_age_at"`
	BeforeCooldown bool     `json:"before_cooldown"`
}

// UnaffectedInstallation checks a missing preselection target against the
// same signed collection as the actual deployment. A wrong version alone
// cannot establish that the advisory is absent, especially at disclosure.
func UnaffectedInstallation(policy Policy, old cidelta.IdentityReading, installed []cidelta.IdentityReading, socketDisabled bool) bool {
	pol, err := validatePolicy(policy)
	if err != nil || old.Name != pol.name || old.Version != pol.From || len(installed) == 0 {
		return false
	}
	rows := append([]cidelta.IdentityReading{old}, installed...)
	if err := cidelta.ValidateReadings(pol.Ecosystem, rows); err != nil {
		return false
	}
	p := planner{pol: pol, ac: newAliasClasses(), ev: cidelta.Evidence{Identities: rows}, socketDisabled: socketDisabled}
	for i := range rows {
		for _, hit := range hitsOf(&rows[i]) {
			p.ac.addHit(hit)
		}
	}
	p.scanMalice()
	id, known := p.ac.classOf(pol.Advisory)
	if !known || !p.carries(&old, id) || len(p.blocks) != 0 || len(p.gaps) != 0 {
		return false
	}
	for i := range installed {
		if p.carries(&installed[i], id) {
			return false
		}
	}
	return true
}

// Screen compares an exact release with the affected installed identity
// before an age-based resolver can hide it. Both inputs must be from the
// same verified snapshot. Plan will check every occurrence of the real delta.
func Screen(policy Policy, now time.Time, old, next cidelta.IdentityReading, socketDisabled bool) (Screening, error) {
	pol, err := validatePolicy(policy)
	if err != nil || now.IsZero() || old.Name != pol.name || next.Name != pol.name || old.Version != pol.From ||
		old.Version == next.Version || pol.To != "" && next.Version != pol.To || next.PublishedAt == nil {
		return Screening{}, errors.New("invalid selection scope")
	}
	rows := []cidelta.IdentityReading{old, next}
	if err := cidelta.ValidateReadings(pol.Ecosystem, rows); err != nil {
		return Screening{}, errors.New("invalid selection evidence")
	}
	pub, err := cidelta.ParseUTCInstant(*next.PublishedAt)
	if err != nil || pub.After(now) {
		return Screening{}, errors.New("invalid publication time")
	}
	due := pub.AddDate(0, 0, pol.CooldownDays)
	out := Screening{Status: NeedsDelta, NormalAgeAt: formatTime(due), BeforeCooldown: now.Before(due), Reasons: []string{}}
	p := planner{pol: pol, now: now, ac: newAliasClasses(), ev: cidelta.Evidence{Identities: rows}, socketDisabled: socketDisabled}
	for i := range rows {
		for _, hit := range hitsOf(&rows[i]) {
			p.ac.addHit(hit)
		}
	}
	p.scanMalice()
	clock := p.timing()
	if next.Signals.Socket.Finding == cidelta.SocketFindingAdverse {
		p.blocks = append(p.blocks, "socket_adverse")
	}
	for _, hit := range hitsOf(&next) {
		id, _ := p.ac.classOf(hit.ID)
		if !p.carries(&old, id) && harmfulSeverity(p.severity(&next, hit.ID)) {
			p.blocks = append(p.blocks, "introduced_adverse_advisory")
		}
	}
	id, known := p.ac.classOf(pol.Advisory)
	switch {
	case len(p.blocks) > 0:
		out.Status, out.Reasons = StatusBlocked, p.blocks
	case len(p.gaps) > 0:
		out.Status, out.Reasons = StatusIncomplete, p.gaps
	case pol.Advisory != "" && !known:
		// During disclosure the public databases may not contain the
		// incident yet. That cannot establish absence of exposure.
		out.Status, out.Reasons = StatusIncomplete, []string{"advisory_not_observed"}
	case pol.Advisory != "" && !p.carries(&old, id):
		out.Status, out.Reasons = StatusUnavailable, []string{"baseline_not_affected"}
	case pol.Advisory != "" && p.carries(&next, id):
		out.Status, out.Reasons = StatusUnavailable, []string{"candidate_still_affected"}
	case clock.Phase == PhasePrepare:
		out.Status, out.Reasons = StatusPreparing, []string{"awaiting_public_disclosure"}
	case out.BeforeCooldown && (pol.Enforce || pol.Tier == TierRoutine):
		out.Status, out.Reasons = StatusWaiting, []string{"release_age_pending"}
	case out.BeforeCooldown:
		out.Reasons = []string{"potential_security_fix", "verify_complete_delta"}
	default:
		out.Reasons = []string{"verify_complete_delta"}
	}
	out.Reasons = sortedUnique(append(out.Reasons, p.omissions...))
	return out, nil
}
