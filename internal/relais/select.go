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

// SelectionChecks includes only explicitly requested companion packages.
// The actual dependency closure is still unknown before resolution.
type SelectionChecks struct {
	SocketDisabled   bool
	Companions       []cidelta.IdentityReading
	MissingCompanion bool
}

// Screen compares an exact release with the affected installed identity
// before an age-based resolver can hide it. All readings must be from the
// same verified snapshot. Plan will check every occurrence of the real delta.
func Screen(policy Policy, now time.Time, old, next cidelta.IdentityReading, checks SelectionChecks) (Screening, error) {
	pol, err := validatePolicy(policy)
	if err != nil || now.IsZero() || old.Name != pol.name || next.Name != pol.name || old.Version != pol.From ||
		old.Version == next.Version || pol.To != "" && next.Version != pol.To || next.PublishedAt == nil {
		return Screening{}, errors.New("invalid selection scope")
	}
	rows := append([]cidelta.IdentityReading{old, next}, checks.Companions...)
	if err := cidelta.ValidateReadings(pol.Ecosystem, rows); err != nil {
		return Screening{}, errors.New("invalid selection evidence")
	}
	var pub time.Time
	for _, r := range rows[1:] {
		if r.PublishedAt == nil {
			return Screening{}, errors.New("missing publication time")
		}
		at, err := cidelta.ParseUTCInstant(*r.PublishedAt)
		if err != nil || at.After(now) {
			return Screening{}, errors.New("invalid publication time")
		}
		if at.After(pub) {
			pub = at
		}
	}
	due := pub.AddDate(0, 0, pol.CooldownDays)
	out := Screening{Status: NeedsDelta, NormalAgeAt: formatTime(due), BeforeCooldown: now.Before(due), Reasons: []string{}}
	p := planner{pol: pol, now: now, ac: newAliasClasses(), ev: cidelta.Evidence{Identities: rows}, socketDisabled: checks.SocketDisabled}
	for i := range rows {
		for _, hit := range hitsOf(&rows[i]) {
			p.ac.addHit(hit)
		}
	}
	p.scanMalice()
	clock := p.timing()
	if checks.MissingCompanion {
		p.gaps = append(p.gaps, "optional_package_incomplete")
		// The missing archive's publication date is unknown.
		out.NormalAgeAt = ""
	}
	id, known := p.ac.classOf(pol.Advisory)
	stillAffected := false
	for i := 1; i < len(rows); i++ {
		r := &rows[i]
		if r.Signals.Socket.Finding == cidelta.SocketFindingAdverse {
			p.blocks = append(p.blocks, "socket_adverse")
		}
		if known && p.carries(r, id) {
			stillAffected = true
		}
		// Compare only versions of the affected package. A companion
		// with its own name needs its own baseline in the actual delta.
		if r.Name != old.Name {
			continue
		}
		for _, hit := range hitsOf(r) {
			alias, _ := p.ac.classOf(hit.ID)
			if !p.carries(&old, alias) && harmfulSeverity(p.severity(r, hit.ID)) {
				p.blocks = append(p.blocks, "introduced_adverse_advisory")
			}
		}
	}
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
	case pol.Advisory != "" && stillAffected:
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
