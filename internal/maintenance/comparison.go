package maintenance

import (
	"bytes"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/maintenance/composerfiles"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/reuse"
	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// The scope here is intentionally smaller than a deployment. Each measured
// distribution has an exact signed archive, lock and installed record, and
// the same regular files. Other dependencies stay in both original locks.
type composerComparison struct {
	decision
	Locked          [2]int             `json:"locked_occurrences"`
	Uncovered       [2]int             `json:"uncovered_occurrences"`
	Installed       []measuredComposer `json:"measured_packages"`
	SourceInstalls  []string           `json:"unmeasured_source_installs"`
	Unmeasured      []composerGap      `json:"unmeasured_packages"`
	PackageExposure string             `json:"package_exposure"`
	Candidates      []candidate        `json:"candidates"`
}

type composerGap struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Reason  string `json:"reason"`
}

type measuredComposer struct {
	Name       string                `json:"name"`
	Version    string                `json:"version"`
	SHA256     string                `json:"sha256"`
	Files      int                   `json:"files"`
	Advisories []cidelta.AdvisoryHit `json:"advisories"`
	Complete   bool                  `json:"advisories_complete"`
	Change     *advisoryChange       `json:"advisory_change,omitempty"`
}

type advisoryChange struct {
	Version    string   `json:"version"`
	Fixed      []string `json:"fixed"`
	Remaining  []string `json:"remaining"`
	Introduced []string `json:"introduced"`
}

func (r Runner) compareComposer(ctx context.Context, o options) (composerComparison, error) {
	p, err := r.responsePolicy(o["policy"], o["head"] != "")
	if err != nil {
		return composerComparison{}, err
	}
	return r.compareComposerPolicy(ctx, o, p)
}

func (r Runner) compareComposerPolicy(ctx context.Context, o options, p relais.Policy) (composerComparison, error) {
	out := composerComparison{
		decision:        decision{Baseline: "unmeasured", Coverage: []string{}},
		PackageExposure: "unverified", Installed: []measuredComposer{}, SourceInstalls: []string{}, Unmeasured: []composerGap{}, Candidates: []candidate{},
	}
	if p.Ecosystem != cidelta.EcosystemComposer || p.Name == "" && o["head"] == "" {
		return out, errors.New("compare requires a Composer policy and either an exact installed target or a candidate lock")
	}
	p.Name = strings.ToLower(p.Name)
	if _, err := relais.Incomplete(p, r.Origin.Clock(), "partial_graph_scope"); err != nil {
		return out, err
	}
	events, err := readEvents(o)
	if err != nil {
		return out, err
	}
	measure := func() (composerComparison, error) {
		m, err := relais.Measure(out.Report, out.BaseSHA256, events)
		out.Measurements = m
		return out, err
	}
	base, baseErr := lock(o["project"], p.Ecosystem)
	head := base
	var headErr error
	if o["head"] != "" {
		head, headErr = read(o["head"], maxLock, false)
	}
	var sub sas.ComposerSubset
	stop := func(reason string) (composerComparison, error) {
		if ctx.Err() != nil {
			return composerComparison{}, ctx.Err()
		}
		out.Coverage = append(out.Coverage, reason)
		if sub.Locked == [2]int{} {
			// A missing input may stop binding before its name checks.
			// Keep any local denial from the other readable inputs.
			sub.LocalBlock = sas.KnownComposerBlock(base, head, r.Blocked)
		}
		report, err := relais.IncompleteWithBlock(p, r.Origin.Clock(), reason, sub.LocalBlock)
		if err != nil {
			return composerComparison{}, err
		}
		out.Report = report
		return measure()
	}

	if baseErr != nil {
		return stop("installed_lock_unavailable")
	}
	out.BaseSHA256 = sas.Digest(base)
	if headErr != nil {
		return stop("candidate_lock_unavailable")
	}
	if o["head"] != "" {
		out.HeadSHA256 = sas.Digest(head)
	}
	if o["bundle"] == "" && o["feed"] == "" {
		return stop("missing_sas_observation")
	}
	v, err := r.verify(ctx, o)
	if err != nil {
		return stop(observationGap(err))
	}
	out.KeyID, out.Snapshot = v.KeyID(), v.Digest()
	feed, err := v.Report(projectlane.ReleasePolicy{CooldownDays: p.CooldownDays}, r.Blocked)
	if err != nil {
		return stop("local_blocklist_unreadable")
	}
	if feed.Snapshot.Ecosystem != p.Ecosystem {
		return stop("policy_ecosystem_mismatch")
	}
	root, err := openPrivateDirectory(o["archives"], "staged archives")
	if err != nil {
		return stop("unavailable_archive_directory")
	}
	defer root.Close()
	sub, err = v.CompareComposer(base, head, r.Origin.Clock(), p.DisclosedAt, r.Blocked, root)
	if err != nil {
		return stop(err.Error())
	}
	out.Locked, out.Uncovered = sub.Locked, sub.Uncovered
	if len(sub.Base) == 0 {
		return stop("missing_installed_release")
	}
	packages, gaps, err := measureComposer(ctx, o["project"], root, base, sub)
	if err != nil {
		return stop(err.Error())
	}
	if current, err := lock(o["project"], p.Ecosystem); err != nil || !bytes.Equal(current, base) {
		return stop("installed_lock_changed")
	}
	if o["head"] != "" {
		if current, err := read(o["head"], maxLock, false); err != nil || !bytes.Equal(current, head) {
			return stop("candidate_lock_changed")
		}
	}
	now := r.Origin.Clock()
	if err := v.CheckTime(now, p.DisclosedAt); err != nil {
		return stop(err.Error())
	}
	disabled := r.SocketDisabled != nil && r.SocketDisabled(p.Ecosystem)
	local := []string{"partial_graph_scope"}
	for _, a := range sub.Base {
		if why := gaps[a.Name]; why != "" {
			// Keep adverse signals in the evidence. Only verified copies
			// can establish exposure or receive credit for a fix.
			delete(sub.Presence.Base, projectlane.Identity{Name: a.Name, Version: a.Version})
			out.Unmeasured = append(out.Unmeasured, composerGap{a.Name, a.Version, why})
			if why == "unmeasured_source_install" {
				out.SourceInstalls = append(out.SourceInstalls, a.Name)
			}
			if !slices.Contains(local, why) {
				local = append(local, why)
			}
		}
	}
	if o["head"] == "" {
		local = append(local, "candidate_lock_required")
	} else if p.To != "" && !sub.Presence.Head[projectlane.Identity{Name: p.Name, Version: p.To}] {
		local = append(local, "target_not_in_deployment")
	}
	if p.Name != "" {
		gaps, err := out.screenComposer(p, now, feed, sub, root, disabled)
		if err != nil {
			return composerComparison{}, err
		}
		local = append(local, gaps...)
	} else {
		out.PackageExposure = "not_applicable"
	}
	if len(packages) > 0 {
		out.Baseline, out.Installed = "measured_archives", packages
	}
	out.Staged = sub.Staged
	out.Coverage = append(out.Coverage, sub.Delta.Reasons...)
	out.Coverage = append(out.Coverage, local[1:]...)
	out.Report, err = relais.Plan(relais.Input{
		Policy: p, Now: now, Delta: sub.Delta, Evidence: sub.Evidence, Presence: &sub.Presence,
		SocketDisabled: disabled, LocalGaps: local, LocalBlock: sub.LocalBlock,
	})
	if err != nil {
		return stop("unmeasured_comparison")
	}
	return measure()
}

func installedRecord(project string) ([]byte, error) {
	bad := errors.New("installed_inventory_unavailable")
	root, err := os.OpenRoot(project)
	if err != nil {
		return nil, bad
	}
	defer root.Close()
	for _, path := range []string{"vendor", "vendor/composer"} {
		info, err := root.Lstat(path)
		if err != nil || !info.IsDir() {
			return nil, bad
		}
	}
	raw, err := readAt(root, "vendor/composer/installed.json", maxLock, false)
	if err != nil {
		return nil, bad
	}
	return raw, nil
}

func measureComposer(ctx context.Context, project string, root *os.Root, base []byte, sub sas.ComposerSubset) ([]measuredComposer, map[string]string, error) {
	record, err := installedRecord(project)
	if err != nil {
		return nil, nil, err
	}
	targets := map[string]string{}
	for _, a := range sub.Base {
		targets[a.Name] = a.Version
	}
	gaps, err := reuse.ComposerInstallGaps(base, record, targets)
	if err != nil {
		return nil, nil, err
	}
	readings := map[projectlane.Identity]cidelta.IdentityReading{}
	for _, r := range sub.Evidence.Identities {
		readings[projectlane.Identity{Name: r.Name, Version: r.Version}] = r
	}
	var out []measuredComposer
	changes := map[projectlane.Identity]*advisoryChange{}
	for _, row := range sub.Delta.Introduced {
		if row.Previous != nil && row.PreviousName == "" && row.ChangeReason == cidelta.ChangeVersion {
			changes[projectlane.Identity{Name: row.Name, Version: *row.Previous}] = &advisoryChange{
				Version: row.Version, Fixed: row.Fixed, Remaining: row.RemainingAdvisories, Introduced: row.IntroducedAdvisories,
			}
		}
	}
	for _, a := range sub.Base {
		if gaps[a.Name] != "" {
			continue
		}
		n, err := composerfiles.Match(ctx, project, root, catalog.Release(a))
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err != nil || n == 0 {
			gaps[a.Name] = "installed_archive_files_unverified"
			continue
		}
		id := projectlane.Identity{Name: a.Name, Version: a.Version}
		r := readings[id]
		change := changes[id]
		if change != nil {
			next := readings[projectlane.Identity{Name: a.Name, Version: change.Version}]
			if !next.AdvisoriesComplete() || !r.AdvisoriesComplete() {
				change = nil
			}
		}
		out = append(out, measuredComposer{Name: a.Name, Version: a.Version, SHA256: a.SHA256,
			Files: n, Advisories: append([]cidelta.AdvisoryHit{}, r.Advisories()...), Complete: r.AdvisoriesComplete(), Change: change})
	}
	if after, err := installedRecord(project); err != nil || !bytes.Equal(record, after) {
		return nil, nil, errors.New("installed_inventory_changed")
	}
	return out, gaps, nil
}

// Only the measured package can receive an exposure label. A negative
// result here never clears the mitigation recommendation for the project.
func (out *composerComparison) screenComposer(p relais.Policy, now time.Time, feed sas.Report, sub sas.ComposerSubset, root *os.Root, disabled bool) ([]string, error) {
	var old cidelta.IdentityReading
	for _, row := range sub.Evidence.Identities {
		if row.Name == p.Name && sub.Presence.Base[projectlane.Identity{Name: row.Name, Version: row.Version}] {
			old = row
			break
		}
	}
	if old.Name == "" {
		return []string{"missing_installed_release"}, nil
	}
	var versions []cidelta.IdentityReading
	var gaps []string
	seen := map[string]bool{}
	for i, result := range feed.Snapshot.Results {
		if result.Request.Name != p.Name {
			continue
		}
		a := result.Artifact
		if a == nil {
			if p.To == "" || p.To == result.Request.Version {
				gaps = append(gaps, result.Gap)
			}
			continue
		}
		next := result.LocalReading(feed.Candidates[i].LocalBlock)
		versions = append(versions, next)
		if old.Version != p.From || a.Version == p.From || p.To != "" && p.To != a.Version || seen[a.Version] {
			continue
		}
		seen[a.Version] = true
		if catalog.CheckArchive(root, catalog.Release(*a)) != nil {
			gaps = append(gaps, "unverified_staged_candidate")
			continue
		}
		checks := relais.SelectionChecks{SocketDisabled: disabled}
		screen, err := relais.Screen(p, now, old, next, checks)
		if err != nil {
			return nil, err
		}
		out.Candidates = append(out.Candidates, candidate{Screening: screen, Version: a.Version,
			Source: a.Source, SHA256: a.SHA256, PublishedAt: a.PublishedAt})
	}
	out.PackageExposure = relais.PackageExposure(p.Advisory, old, versions)
	if old.Version != p.From {
		gaps = append(gaps, "target_not_installed")
	} else if len(out.Candidates) == 0 {
		gaps = append(gaps, "no_fix_candidate")
	}
	return gaps, nil
}
