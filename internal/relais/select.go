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
	NormalAgeAt    string   `json:"normal_age_at,omitempty"`
	BeforeCooldown bool     `json:"before_cooldown"`
}

// PackageExposure describes only the measured package. The advisory must
// appear on at least one signed version of that name. Missing signals can
// preserve an affirmative finding but cannot establish absence.
func PackageExposure(advisory string, installed cidelta.IdentityReading, versions []cidelta.IdentityReading) string {
	if advisory == "" {
		return "not_applicable"
	}
	p := planner{ac: newAliasClasses()}
	for _, row := range versions {
		if row.Name != installed.Name || row.Ecosystem != installed.Ecosystem {
			continue
		}
		for _, hit := range row.Advisories() {
			p.ac.addHit(hit)
		}
	}
	for _, hit := range installed.Advisories() {
		p.ac.addHit(hit)
	}
	id, known := p.ac.classOf(advisory)
	if !known {
		return "unverified"
	}
	if p.carries(&installed, id) {
		return "affected"
	}
	if !installed.AdvisoriesComplete() {
		return "unverified"
	}
	return "not_affected"
}

// UnaffectedInstallation checks exposure across the deployment. Neither
// a missing predecessor nor a clean target rules out an affected sibling.
// The caller binds installed readings and witnesses to the same snapshot.
func UnaffectedInstallation(policy Policy, old cidelta.IdentityReading, installed []cidelta.IdentityReading, socketDisabled bool, witnesses ...cidelta.IdentityReading) bool {
	pol, err := validatePolicy(policy)
	if err != nil || old.Name != pol.name || old.Version != pol.From || len(installed) == 0 {
		return false
	}
	rows := append([]cidelta.IdentityReading(nil), installed...)
	seen := make(map[identity]bool)
	for _, r := range rows {
		seen[identity{r.Name, r.Version}] = true
	}
	present := seen[identity{old.Name, old.Version}]
	for _, r := range append([]cidelta.IdentityReading{old}, witnesses...) {
		key := identity{r.Name, r.Version}
		if !seen[key] {
			rows = append(rows, r)
			seen[key] = true
		}
	}
	if err := cidelta.ValidateReadings(pol.Ecosystem, rows); err != nil {
		return false
	}
	p := planner{pol: pol, ac: newAliasClasses(), ev: cidelta.Evidence{Identities: rows}, socketDisabled: socketDisabled}
	for i := range rows {
		for _, hit := range rows[i].Advisories() {
			p.ac.addHit(hit)
		}
	}
	p.scanMalice()
	id, known := p.ac.classOf(pol.Advisory)
	if !known || !present && !p.carries(&old, id) || len(p.blocks) != 0 || len(p.gaps) != 0 {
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
	// Residents belong to installed occurrences of the watched names
	// and to the same signed advisory batch. A lock entry alone is not
	// evidence that an advisory was already present.
	Residents  []cidelta.IdentityReading
	Unmeasured map[string]bool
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
	proposed := rows[1:]
	seen := map[identity]bool{}
	for _, r := range rows {
		seen[identity{r.Name, r.Version}] = true
	}
	resident := map[identity]bool{{old.Name, old.Version}: true}
	for _, r := range checks.Residents {
		k := identity{r.Name, r.Version}
		resident[k] = true
		if !seen[k] {
			rows = append(rows, r)
			seen[k] = true
		}
	}
	if err := cidelta.ValidateReadings(pol.Ecosystem, rows); err != nil {
		return Screening{}, errors.New("invalid selection evidence")
	}
	var pub time.Time
	for _, r := range proposed {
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
		for _, hit := range rows[i].Advisories() {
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
	type finding struct{ name, advisory string }
	present := map[finding]bool{}
	missingAdvisories := map[string]bool{}
	for i := range rows {
		r := &rows[i]
		if !resident[identity{r.Name, r.Version}] {
			continue
		}
		if !r.AdvisoriesComplete() {
			// scanMalice already recorded the coverage gap. It prevents
			// proving absence only for this package, never for a neighbor.
			missingAdvisories[r.Name] = true
		}
		for _, hit := range r.Advisories() {
			alias, _ := p.ac.classOf(hit.ID)
			present[finding{r.Name, alias}] = true
		}
	}
	stillAffected := false
	for i := range proposed {
		r := &proposed[i]
		if r.Signals.Socket.Finding == cidelta.SocketFindingAdverse {
			p.blocks = append(p.blocks, "socket_adverse")
		}
		if known && p.carries(r, id) {
			stillAffected = true
		}
		for _, hit := range r.Advisories() {
			alias, _ := p.ac.classOf(hit.ID)
			if present[finding{r.Name, alias}] || missingAdvisories[r.Name] || !harmfulSeverity(p.severity(r, hit.ID)) {
				continue
			}
			if checks.Unmeasured[r.Name] {
				p.gaps = append(p.gaps, "companion_baseline_unverified")
			} else {
				p.blocks = append(p.blocks, "introduced_adverse_advisory")
			}
		}
	}
	switch {
	case len(p.blocks) > 0:
		out.Status, out.Reasons = StatusBlocked, append(p.blocks, p.gaps...)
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
