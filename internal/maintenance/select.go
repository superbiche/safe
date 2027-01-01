package maintenance

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
)

// Selection concerns only the installed identity and its possible replacements.
// Neither a candidate lock nor the eventual script plan exists at this point.
type selection struct {
	SchemaVersion    int           `json:"schema_version"`
	Mode             string        `json:"mode"`
	Authority        string        `json:"authority"`
	Tier             string        `json:"tier"`
	Timing           relais.Timing `json:"timing"`
	Ecosystem        string        `json:"ecosystem"`
	Name             string        `json:"name"`
	From             string        `json:"from"`
	Advisory         string        `json:"advisory,omitempty"`
	EvaluatedAt      string        `json:"evaluated_at"`
	Baseline         string        `json:"baseline"`
	Profile          string        `json:"profile,omitempty"`
	BaseSHA256       string        `json:"base_sha256,omitempty"`
	Snapshot         string        `json:"snapshot_sha256,omitempty"`
	KeyID            string        `json:"key_id,omitempty"`
	RequiresArchives bool          `json:"requires_archives"`
	Reasons          []string      `json:"reasons"`
	Mitigation       string        `json:"mitigation"`
	Candidates       []candidate   `json:"candidates"`
}

type candidate struct {
	relais.Screening
	NPMGroup    *sas.NPMGroup `json:"npm_group,omitempty"`
	Version     string        `json:"version"`
	Source      string        `json:"source"`
	SHA256      string        `json:"sha256"`
	PublishedAt string        `json:"published_at"`
}

// A release can be listed twice, once on its own and once under an
// installation alias. Never offer the executable in place of its launcher.
func payloadVersions(feed sas.Report, groups map[int][]int, entries []cidelta.Archive, name string) map[string]bool {
	versions := make(map[string]bool)
	keys := make(map[string]bool)
	for root, members := range groups {
		if feed.Snapshot.Results[root].Request.Name != name {
			continue
		}
		for _, i := range members {
			r := feed.Snapshot.Results[i]
			if r.Request.Name != name {
				continue
			}
			keys[r.Request.NPMInstallAs] = true
			if r.NPMOptionalVersion != "" {
				versions[r.NPMOptionalVersion] = true
			}
		}
	}
	if len(keys) == 0 {
		return versions
	}
	// A lock draft carries exact registry versions without local aliases.
	// Recognize the old platform builds from the lock, including optional
	// builds for other platforms. A shared package can lose its optional
	// flag, so also match the actual install keys requested for this tool.
	for _, entry := range entries {
		if entry.Name == name && entry.Alias != "" && (entry.Optional || keys[entry.Alias]) {
			versions[entry.Version] = true
		}
	}
	return versions
}

type companionBaseline struct {
	readings []cidelta.IdentityReading
	gap      bool
}

// Index only companion names. Require the measured location and an
// exact match with this signed batch before crediting a resident finding.
func installedCompanions(feed sas.Report, entries []cidelta.Archive, resident reuse.Installation) map[string]*companionBaseline {
	prior := map[string]*companionBaseline{}
	observed := map[projectlane.Identity]int{}
	for i, r := range feed.Snapshot.Results {
		if r.Request.NPMOptionalOf != "" {
			prior[r.Request.Name] = &companionBaseline{}
		}
		if a := r.Artifact; a != nil {
			observed[projectlane.Identity{Name: a.Name, Version: a.Version}] = i
		}
	}
	if len(prior) == 0 {
		return nil
	}
	seen := map[projectlane.Identity]bool{}
	for _, entry := range entries {
		b := prior[entry.Name]
		if b == nil || resident.Profile != "" && entry.Dev || !resident.Locations[entry.Path] {
			continue
		}
		id := projectlane.Identity{Name: entry.Name, Version: entry.Version}
		idx, ok := observed[id]
		if !ok {
			b.gap = true
			continue
		}
		r := feed.Snapshot.Results[idx]
		if entry.Source != r.Artifact.Source || entry.Integrity == "" || entry.Integrity != r.Artifact.Integrity {
			b.gap = true
			continue
		}
		if !seen[id] {
			b.readings = append(b.readings, r.LocalReading(feed.Candidates[idx].LocalBlock))
			seen[id] = true
		}
	}
	return prior
}

func companionChecks(feed sas.Report, members []int, disabled bool, old, next *sas.Artifact, prior map[string]*companionBaseline) relais.SelectionChecks {
	checks := relais.SelectionChecks{SocketDisabled: disabled}
	seen := map[projectlane.Identity]bool{{Name: old.Name, Version: old.Version}: true, {Name: next.Name, Version: next.Version}: true}
	checks.Unmeasured = map[string]bool{}
	for _, i := range members {
		r := feed.Snapshot.Results[i]
		name := r.Request.Name
		if _, ok := checks.Unmeasured[name]; !ok && prior[name] != nil {
			checks.Residents = append(checks.Residents, prior[name].readings...)
			checks.Unmeasured[name] = prior[name].gap
		}
		if r.Artifact == nil {
			checks.MissingCompanion = true
			continue
		}
		key := projectlane.Identity{Name: r.Artifact.Name, Version: r.Artifact.Version}
		if !seen[key] {
			checks.Companions = append(checks.Companions, r.LocalReading(feed.Candidates[i].LocalBlock))
			seen[key] = true
		}
	}
	return checks
}

func (r Runner) selectVersions(ctx context.Context, o options) (selection, error) {
	p, err := r.responsePolicy(o["policy"], false)
	if err != nil {
		return selection{}, err
	}
	return r.selectPolicy(ctx, o, p)
}

func (r Runner) selectPolicy(ctx context.Context, o options, p relais.Policy) (selection, error) {
	if p.Name == "" {
		return selection{}, errors.New("selection requires an exact installed name and version")
	}
	if p.Ecosystem == cidelta.EcosystemComposer {
		p.Name = strings.ToLower(p.Name)
	}
	now := r.Origin.Clock()
	clock, err := relais.Incomplete(p, now, "candidate_lock_required")
	if err != nil {
		return selection{}, err
	}
	out := selection{SchemaVersion: relais.SchemaVersion, Mode: "observer", Authority: "none", Tier: p.Tier, Timing: clock.Timing, EvaluatedAt: clock.EvaluatedAt,
		Ecosystem: p.Ecosystem, Name: p.Name, From: p.From, Advisory: p.Advisory, Baseline: "unmeasured", Reasons: []string{}, Mitigation: clock.Mitigation.Status, Candidates: []candidate{}}
	stop := func(reason string) (selection, error) { out.Reasons = append(out.Reasons, reason); return out, nil }
	base, err := lock(o["project"], p.Ecosystem)
	if err != nil {
		return stop("installed_lock_unavailable")
	}
	out.BaseSHA256 = sas.Digest(base)
	entries, err := cidelta.Archives(base, p.Ecosystem)
	if err != nil {
		return stop("unsupported_inventory")
	}
	resident, provenance, err := r.baseline(o, p, base, entries)
	out.Baseline, out.Profile = provenance, resident.Profile
	if err != nil {
		return stop(err.Error())
	}
	var occurrences []cidelta.Archive
	for _, entry := range entries {
		if entry.Name == p.Name && entry.Version == p.From && (resident.Profile == "" || !entry.Dev) &&
			(p.Ecosystem != cidelta.EcosystemNPM || resident.Locations[entry.Path]) {
			occurrences = append(occurrences, entry)
		}
	}
	if len(occurrences) == 0 {
		// Still check the advisory against installed versions. A missing
		// policy target could simply name an outdated inventory.
		out.Reasons = append(out.Reasons, "target_not_installed")
		if o["trust"] == "" || p.Tier == relais.TierRoutine {
			return out, nil
		}
	}
	if o["bundle"] == "" && o["feed"] == "" {
		return stop("missing_sas_observation")
	}
	verified, err := r.verify(ctx, o)
	if err != nil {
		if ctx.Err() != nil {
			return selection{}, ctx.Err()
		}
		return stop(observationGap(err))
	}
	now = r.Origin.Clock()
	out.KeyID, out.Snapshot = verified.KeyID(), verified.Digest()
	if err := verified.CheckTime(now, p.DisclosedAt); err != nil {
		return stop(err.Error())
	}
	feed, err := verified.Report(projectlane.ReleasePolicy{CooldownDays: p.CooldownDays}, r.Blocked)
	if err != nil {
		return stop("local_blocklist_unreadable")
	}
	if feed.Snapshot.Ecosystem != p.Ecosystem {
		return stop("policy_ecosystem_mismatch")
	}
	groups := feed.Snapshot.OptionalPackages()
	payloads := payloadVersions(feed, groups, entries, p.Name)
	isLauncher := func(r sas.Result) bool {
		return r.Request.Name == p.Name && r.Request.NPMOptionalOf == "" && (r.Artifact == nil || !payloads[r.Artifact.Version])
	}
	var old sas.Result
	for i, result := range feed.Snapshot.Results {
		if !isLauncher(result) {
			continue
		}
		if feed.Candidates[i].LocalBlock {
			return stop("local_blocklist")
		}
		if a := result.Artifact; a != nil && a.Version == p.From {
			old = result
		}
	}
	if old.Artifact == nil {
		return stop("missing_installed_release")
	}
	disabled := r.SocketDisabled != nil && r.SocketDisabled(p.Ecosystem)
	confirmAbsence := func(witnesses ...cidelta.IdentityReading) (selection, error) {
		absent := absentLocations(resident, entries)
		scope := cidelta.Deployment{Production: resident.Profile != "", AbsentBase: absent, AbsentHead: absent}
		binding, err := verified.BindDeployment(base, base, now, p.DisclosedAt, r.Blocked, "", scope)
		if err != nil {
			return stop("verify_other_exposure")
		}
		var installed []cidelta.IdentityReading
		for _, item := range binding.Evidence.Identities {
			if binding.Presence.Base[projectlane.Identity{Name: item.Name, Version: item.Version}] {
				installed = append(installed, item)
			}
		}
		if !relais.UnaffectedInstallation(p, old.Reading(), installed, disabled, witnesses...) {
			return stop("verify_other_exposure")
		}
		out.Mitigation = relais.MitigationNotApplicable
		return out, nil
	}
	if len(occurrences) == 0 {
		return confirmAbsence()
	}
	for _, entry := range occurrences {
		if entry.Source != old.Artifact.Source || entry.Integrity != "" && entry.Integrity != old.Artifact.Integrity {
			return stop("artifact_source_or_integrity_mismatch")
		}
		if entry.Integrity == "" {
			if p.Ecosystem != "composer" {
				return stop("missing_integrity")
			}
			out.RequiresArchives = true
		}
	}
	prior := installedCompanions(feed, entries, resident)
	seen := map[string]bool{}
	var witnesses []cidelta.IdentityReading
	for i, result := range feed.Snapshot.Results {
		if !isLauncher(result) {
			continue
		}
		a := result.Artifact
		if a == nil {
			if p.To == "" || p.To == result.Request.Version || result.Request.Version == "" {
				out.Reasons = append(out.Reasons, result.Gap)
			}
			continue
		}
		if a.Version == p.From || p.To != "" && a.Version != p.To || seen[a.Version] {
			continue
		}
		seen[a.Version] = true
		witnesses = append(witnesses, result.Reading())
		checks := companionChecks(feed, groups[i], disabled, old.Artifact, a, prior)
		assessment, err := relais.Screen(p, now, old.Reading(), result.Reading(), checks)
		if err != nil {
			return selection{}, err
		}
		out.Candidates = append(out.Candidates, candidate{Screening: assessment, NPMGroup: feed.Candidates[i].NPMGroup, Version: a.Version, Source: a.Source, SHA256: a.SHA256, PublishedAt: a.PublishedAt})
	}
	if len(out.Candidates) == 0 {
		return stop("no_fix_candidate")
	}
	// A mismatched advisory must not start an incident on an unaffected
	// deployment. Keep any unrelated release on its normal age policy.
	if !slices.ContainsFunc(out.Candidates, func(c candidate) bool {
		return !slices.Contains(c.Reasons, "baseline_not_affected")
	}) {
		return confirmAbsence(witnesses...)
	}
	return out, nil
}
