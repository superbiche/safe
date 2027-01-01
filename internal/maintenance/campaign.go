package maintenance

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/maintenance/composerfiles"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais"
	"github.com/superbiche/safe/internal/relais/ranges"
	"github.com/superbiche/safe/internal/relais/requirements"
	"github.com/superbiche/safe/internal/sas"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// Campaigns sit on both sides of resolution. Never read a previous
// selection as authority, even when rechecking a lock made from it.
type campaignReport struct {
	SchemaVersion      int               `json:"schema_version"`
	Mode               string            `json:"mode"`
	Authority          string            `json:"authority"`
	Prompts            int               `json:"observer_prompts"`
	State              string            `json:"state"`
	Stage              string            `json:"stage"`
	Scope              string            `json:"scope"`
	Ecosystem          string            `json:"ecosystem"`
	BaseSHA256         string            `json:"base_sha256,omitempty"`
	ManifestSHA256     string            `json:"manifest_sha256,omitempty"`
	CandidatesSHA256   string            `json:"candidates_sha256,omitempty"`
	HeadSHA256         string            `json:"head_sha256,omitempty"`
	HeadManifestSHA256 string            `json:"head_manifest_sha256,omitempty"`
	Snapshot           string            `json:"snapshot_sha256,omitempty"`
	KeyID              string            `json:"key_id,omitempty"`
	ExpiresAt          string            `json:"expires_at,omitempty"`
	Holds              []string          `json:"holds"`
	ConstraintIssues   []constraintIssue `json:"constraint_issues,omitempty"`
	Targets            []campaignTarget  `json:"targets"`
	Resolution         *resolution       `json:"resolution,omitempty"`
	Renovate           *renovateReport   `json:"renovate,omitempty"`
}

// A one-based location in the candidate lock, without package names, paths
// or raw requirements. For a missing dependency the entry is its parent
// (zero for the project) and section identifies the parent's declarations.
type constraintIssue struct {
	Reason  string `json:"reason"`
	Entry   int    `json:"entry"`
	Section string `json:"section,omitempty"`
}

type campaignTarget struct {
	Name              string        `json:"name"`
	From              string        `json:"from"`
	Advisory          string        `json:"advisory,omitempty"`
	Tier              string        `json:"tier"`
	Enforce           bool          `json:"enforce"`
	Timing            relais.Timing `json:"timing"`
	Mitigation        string        `json:"mitigation"`
	Baseline          string        `json:"baseline"`
	Profile           string        `json:"profile,omitempty"`
	PackageExposure   string        `json:"package_exposure,omitempty"`
	ParentConstraints int           `json:"parent_constraints"`
	Uncovered         int           `json:"uncovered_occurrences,omitempty"`
	Unobserved        []string      `json:"unobserved_versions"`
	Coverage          []string      `json:"coverage_gaps"`
	Reasons           []string      `json:"reasons"`
	Choice            relais.Choice `json:"choice"`
	Recheck           *decision     `json:"recheck,omitempty"`
}

type resolution struct {
	RecheckRequired bool                `json:"recheck_required"`
	Requests        []resolutionRequest `json:"requests"`
	Renovate        *renovateLookup     `json:"renovate_lookup,omitempty"`
}

type resolutionRequest struct {
	Name           string        `json:"name"`
	From           string        `json:"from"`
	To             string        `json:"to"`
	BeforeCooldown bool          `json:"before_cooldown"`
	NormalAgeAt    string        `json:"normal_age_at"`
	Source         string        `json:"source"`
	Integrity      string        `json:"integrity"`
	SHA256         string        `json:"sha256"`
	NPMGroup       *sas.NPMGroup `json:"npm_group,omitempty"`
	Direct         bool          `json:"direct"`
	Operand        string        `json:"operand,omitempty"`
	Edits          []pinEdit     `json:"edits"`
}

type pinEdit struct {
	Section string `json:"section"`
	From    string `json:"from"`
	To      string `json:"to"`
}

type campaignRun struct {
	campaignReport
	base, head campaignProject
	feed       sas.Report
	shortlist  map[string]map[string]bool
}

func (r Runner) campaign(ctx context.Context, o options) (campaignReport, error) {
	policies, err := r.campaignPolicies(o)
	if err != nil {
		return campaignReport{}, err
	}
	eco := policies[0].Ecosystem
	a := campaignRun{campaignReport: campaignReport{
		SchemaVersion: relais.SchemaVersion, Mode: "observer", Authority: "none", State: relais.StateOpen,
		Ecosystem: eco, Stage: "selection", Scope: "deployment", Holds: []string{},
	}}
	if o["scope"] == "subset" {
		a.Scope = "subset"
	}
	if o["candidates"] != "" {
		if err := a.limitTo(o["candidates"], policies); err != nil {
			return campaignReport{}, err
		}
	}
	a.base = readProject(o["project"], eco)
	if a.base.lock != nil {
		a.BaseSHA256 = sas.Digest(a.base.lock)
	}
	if a.base.manifest != nil {
		a.ManifestSHA256 = sas.Digest(a.base.manifest)
	}
	if a.base.gap != "" {
		a.Holds = append(a.Holds, "installed_"+a.base.gap)
	}
	if o["candidate"] != "" {
		a.Stage = "recheck"
		a.head = readProject(o["candidate"], eco)
		if a.head.lock != nil {
			a.HeadSHA256 = sas.Digest(a.head.lock)
		}
		if a.head.manifest != nil {
			a.HeadManifestSHA256 = sas.Digest(a.head.manifest)
		}
		if a.head.gap != "" {
			a.Holds = append(a.Holds, "candidate_"+a.head.gap)
		}
	}
	if o["trust"] == "" {
		a.Holds = append(a.Holds, "missing_sas_observation")
	} else if v, err := r.verify(ctx, o); err != nil {
		a.Holds = append(a.Holds, observationGap(err))
	} else if a.feed, err = v.Report(projectlane.ReleasePolicy{CooldownDays: policies[0].CooldownDays}, r.Blocked); err != nil {
		a.Holds = append(a.Holds, "local_blocklist_unreadable")
	} else {
		a.Snapshot, a.KeyID, a.ExpiresAt = v.Digest(), v.KeyID(), a.feed.Snapshot.ExpiresAt
		if a.feed.Snapshot.Ecosystem != eco {
			a.Holds = append(a.Holds, "policy_ecosystem_mismatch")
		}
	}
	a.inspectInventory(r.Blocked)
	var requests []resolutionRequest
	for _, p := range policies {
		if ctx.Err() != nil {
			return campaignReport{}, ctx.Err()
		}
		row, request, err := a.choose(ctx, r, o, p)
		if err != nil {
			return campaignReport{}, err
		}
		a.Targets = append(a.Targets, row)
		if request != nil {
			requests = append(requests, *request)
		}
	}
	if file := o["renovate-selection"]; file != "" {
		if err := a.compareRenovate(file, requests, len(policies[0].Scripts)); err != nil {
			return campaignReport{}, err
		}
	}
	if len(a.Holds) == 0 && a.Stage == "recheck" {
		if a.Renovate != nil && a.Renovate.Selection == "changed" {
			a.Holds = append(a.Holds, "renovate_selection_changed")
		}
		if !manifestMatches(a.base.manifest, a.head.manifest, requests) {
			a.Holds = append(a.Holds, "candidate_manifest_mismatch")
		}
		if err := a.checkResolved(ctx, r, o, policies); err != nil {
			return campaignReport{}, err
		}
	}
	if len(a.Holds) == 0 && a.Stage == "selection" && len(requests) > 0 {
		a.Resolution = resolverInput(eco, requests)
	}
	if ctx.Err() != nil {
		return campaignReport{}, ctx.Err()
	}
	if len(a.Holds) == 0 {
		// Reject a concurrent project edit, trust rotation or mirror refresh.
		// Never mix observations to assemble a single resolver request.
		v, err := r.verify(ctx, o)
		if err != nil || v.KeyID() != a.KeyID || v.Digest() != a.Snapshot ||
			!a.base.same(readProject(o["project"], eco)) ||
			a.Stage == "recheck" && !a.head.same(readProject(o["candidate"], eco)) ||
			v.CheckTime(r.Origin.Clock(), "") != nil {
			return campaignReport{}, errors.New("campaign inputs changed or expired, repeat selection")
		}
	}
	return a.campaignReport, ctx.Err()
}

// An adverse advisory already in the installation does not hold a
// different upgrade. Known malicious artifacts and local name blocks do,
// even if they are outside the target or the observation is incomplete.
func (a *campaignRun) inspectInventory(blocked sas.LocalBlock) {
	known := map[projectlane.Identity]bool{}
	for _, c := range a.feed.Candidates {
		if c.Checks == "blocked" {
			known[projectlane.Identity{Name: c.Name, Version: c.Version}] = true
		}
	}
	for _, project := range []*campaignProject{&a.base, &a.head} {
		raw := project.lock
		if raw == nil {
			continue
		}
		var entries []cidelta.Archive
		if a.Ecosystem == cidelta.EcosystemComposer {
			occurrences, err := cidelta.ComposerOccurrences(raw)
			if err != nil {
				a.Holds = append(a.Holds, "unsupported_inventory")
			}
			for _, o := range occurrences {
				entries = append(entries, o.Archive)
			}
		} else {
			var err error
			entries, err = cidelta.Archives(raw, a.Ecosystem)
			if err != nil {
				a.Holds = append(a.Holds, "unsupported_inventory")
			}
		}
		project.entries = entries
		for _, e := range entries {
			if known[projectlane.Identity{Name: e.Name, Version: e.Version}] {
				a.Holds = append(a.Holds, "blocked_artifact")
			}
			for _, name := range []string{e.Name, e.Alias} {
				if name == "" {
					continue
				}
				if blocked == nil {
					a.Holds = append(a.Holds, "local_blocklist_unreadable")
					continue
				}
				hit, err := blocked(a.Ecosystem, name)
				if err != nil {
					a.Holds = append(a.Holds, "local_blocklist_unreadable")
				}
				if hit {
					a.Holds = append(a.Holds, "local_blocklist")
				}
			}
		}
	}
	slices.Sort(a.Holds)
	a.Holds = slices.Compact(a.Holds)
}

func (a *campaignRun) choose(ctx context.Context, r Runner, o options, p relais.Policy) (campaignTarget, *resolutionRequest, error) {
	clock, err := relais.Incomplete(p, r.Origin.Clock(), "candidate_lock_required")
	if err != nil {
		return campaignTarget{}, nil, err
	}
	t := campaignTarget{
		Name: p.Name, From: p.From, Advisory: p.Advisory, Tier: p.Tier, Enforce: p.Enforce,
		Timing: clock.Timing, Mitigation: clock.Mitigation.Status, Baseline: "unmeasured",
		Coverage: []string{}, Reasons: []string{}, Choice: relais.Choice{Options: []relais.Option{}},
		Unobserved: a.unobserved(p.Name, p.From),
	}
	if len(a.Holds) > 0 {
		return t, nil, nil
	}
	req := a.base.index.For(p.Name)
	t.ParentConstraints = len(req.Require)
	var candidates []candidate
	var key, snapshot, base string
	var needsArchives bool
	if a.Scope == "subset" {
		d, err := r.compareComposerPolicy(ctx, o, p)
		if err != nil {
			return t, nil, err
		}
		t.Baseline, t.Coverage, t.Uncovered, t.PackageExposure = d.Baseline, d.Coverage, d.Uncovered[0], d.PackageExposure
		key, snapshot, base, candidates = d.KeyID, d.Snapshot, d.BaseSHA256, d.Candidates
		if d.Status == relais.StatusBlocked {
			t.Reasons = append(t.Reasons, d.Reasons...)
			return t, nil, nil
		}
	} else {
		s, err := r.selectPolicy(ctx, o, p)
		if err != nil {
			return t, nil, err
		}
		t.Baseline, t.Profile, t.Coverage, t.Mitigation = s.Baseline, s.Profile, s.Reasons, s.Mitigation
		key, snapshot, base, candidates = s.KeyID, s.Snapshot, s.BaseSHA256, s.Candidates
		needsArchives = s.RequiresArchives || o["archives"] != ""
	}
	if len(candidates) == 0 {
		t.Reasons = append(t.Reasons, "no_screened_release")
		return t, nil, nil
	}
	if key != a.KeyID || snapshot != a.Snapshot || base != a.BaseSHA256 {
		return t, nil, errors.New("campaign inputs changed during screening, retry")
	}
	contracts := a.base.index.HasContracts(p.Name)
	if contracts {
		req = a.contracts(ctx, o, a.base.index, p.Name, p.From)
	}
	// A full Composer inventory can have no dist.shasum. Check the
	// installed archive once and each candidate before ranking so a
	// missing release cannot hide another verifiable fix.
	var archives *os.Root
	if needsArchives {
		if root, err := openPrivateDirectory(o["archives"], "staged archives"); err == nil {
			defer root.Close()
			if stagedArchive(root, a.release(p.Name, p.From)) {
				archives = root
			}
		}
	}
	options := make([]relais.Option, 0, len(candidates))
	for _, c := range candidates {
		if ctx.Err() != nil {
			return t, nil, ctx.Err()
		}
		option := relais.Option{Screening: c.Screening, Version: c.Version}
		if a.shortlist != nil && !a.shortlist[p.Name][c.Version] {
			option.Excluded = []string{"outside_campaign"}
		} else if needsArchives && !stagedArchive(archives, a.release(p.Name, c.Version)) {
			option.Excluded = []string{"unverified_staged_archives"}
		} else if contracts && req.Issue == "" {
			if why := a.contracts(ctx, o, a.base.index, p.Name, c.Version).Issue; why != "" {
				option.Excluded = []string{why}
			}
		}
		options = append(options, option)
	}
	t.Choice = relais.Choose(p, req, options, o["pins"] == "update")
	selected := t.Choice.Selected()
	if selected == "" {
		t.Reasons = append(t.Reasons, "no_compatible_release_now")
		return t, nil, nil
	}
	for _, c := range candidates {
		if c.Version != selected {
			continue
		}
		artifact := a.release(p.Name, selected)
		if artifact == nil || artifact.SHA256 != c.SHA256 || artifact.Source != c.Source {
			return t, nil, errors.New("selection did not match the observed release")
		}
		request := resolutionFor(p, req, c, artifact.Integrity)
		return t, &request, nil
	}
	return t, nil, errors.New("missing selected release")
}

func (a *campaignRun) release(name, version string) *sas.Artifact {
	for _, row := range a.feed.Snapshot.Results {
		if artifact := row.Artifact; artifact != nil && row.Request.NPMOptionalOf == "" && artifact.Name == name && artifact.Version == version {
			return artifact
		}
	}
	return nil
}

func (a *campaignRun) contracts(ctx context.Context, o options, project *requirements.Index, name, version string) requirements.Requirements {
	missing := requirements.Requirements{Issue: "provider_archive_required"}
	archive := a.release(name, version)
	if archive == nil || o["archives"] == "" {
		return missing
	}
	root, err := openPrivateDirectory(o["archives"], "staged archives")
	if err != nil {
		return missing
	}
	defer root.Close()
	manifest, err := composerfiles.Manifest(ctx, root, catalog.Release(*archive))
	if err != nil {
		return missing
	}
	return project.ForDistribution(name, manifest)
}

func stagedArchive(root *os.Root, artifact *sas.Artifact) bool {
	return root != nil && artifact != nil && catalog.CheckArchive(root, catalog.Release(*artifact)) == nil
}

func resolutionFor(p relais.Policy, req requirements.Requirements, c candidate, integrity string) resolutionRequest {
	out := resolutionRequest{Name: p.Name, From: p.From, To: c.Version, Source: c.Source, SHA256: c.SHA256, Integrity: integrity,
		NPMGroup: c.NPMGroup, NormalAgeAt: c.NormalAgeAt, BeforeCooldown: c.BeforeCooldown, Direct: len(req.Root) > 0, Edits: []pinEdit{}}
	for _, root := range req.Root {
		if _, ok := ranges.Pin(p.Ecosystem, root.Expression); ok {
			out.Edits = append(out.Edits, pinEdit{root.Section, root.Expression, relais.UpdatedPin(p.Ecosystem, root.Expression, c.Version)})
		}
	}
	if p.Ecosystem == cidelta.EcosystemComposer {
		out.Operand = p.Name + ":" + strings.TrimPrefix(c.Version, "v")
	} else if len(out.Edits) > 0 {
		// A named npm install can raise a range or add a transitive
		// dependency as a project root. Only offer exact pin changes.
		out.Operand = p.Name + "@" + c.Version
	}
	return out
}

func (a *campaignRun) constraints(ctx context.Context, o options, project campaignProject, name, version string) requirements.Requirements {
	if a.base.index.HasContracts(name) || a.head.index.HasContracts(name) {
		verified := a.contracts(ctx, o, project.index, name, version)
		if verified.Issue == "" {
			return verified
		}
		// Retain the gap as well as direct restrictions on the name
		// that can be compared without trusting the virtual contract.
		req := project.index.For(name)
		req.Issue = verified.Issue
		return req
	}
	return project.index.For(name)
}

func (a *campaignRun) unselectedChange(ctx context.Context, o options, name string) string {
	// Compare with the actual base, even if the policy's from is stale.
	old := a.base.occurrences(name)
	if !slices.Equal(old, a.head.occurrences(name)) {
		return "unselected_target_changed"
	}
	if len(old) == 0 {
		// A stale campaign row may name a package absent from both
		// inventories. It can still be newly required by this update.
		for _, missing := range a.head.index.MissingSince(a.base.index) {
			if missing.Name == name {
				return requirements.IssueParentMissing
			}
		}
		return ""
	}
	// If there is no single version, do not infer compatibility with
	// a new constraint from whichever copy the parser encountered last.
	version := old[0].Version
	for _, entry := range old {
		if entry.Name != name || entry.Version != version {
			version = ""
			break
		}
	}
	previous := a.constraints(ctx, o, a.base, name, version)
	current := a.constraints(ctx, o, a.head, name, version)
	return relais.ResolvedConstraintGap(a.Ecosystem, current, version, &previous)
}

// An otherwise eligible fix can share a stale or hand-combined lock
// with an incompatible transitive update. Compare physical copies, not
// a union of every parent's ranges for all versions of the same name.
func (a *campaignRun) checkUnnamed(ctx context.Context, o options, named map[string]bool) {
	base := make(map[string]cidelta.Archive, len(a.base.entries))
	for _, entry := range a.base.entries {
		base[entry.Path] = entry
	}
	for i, entry := range a.head.entries {
		if named[entry.Name] || named[entry.Alias] {
			continue
		}
		current := a.head.index.ForOccurrence(entry.Name, entry.Path)
		var previous *requirements.Requirements
		if base[entry.Path] == entry {
			old := a.base.index.ForOccurrence(entry.Name, entry.Path)
			previous = &old
		} else if current.Issue == requirements.IssueProvides {
			current = a.constraints(ctx, o, a.head, entry.Name, entry.Version)
		}
		if gap := relais.UnnamedConstraintGap(a.Ecosystem, current, entry.Version, previous); gap != "" {
			a.Holds = append(a.Holds, gap)
			a.ConstraintIssues = append(a.ConstraintIssues, constraintIssue{Reason: gap, Entry: i + 1})
		}
	}
	// A required copy may have disappeared entirely. It cannot be found by
	// scanning the surviving entries, even if the parent is itself selected.
	missing := a.head.index.MissingSince(a.base.index)
	if len(missing) == 0 {
		return
	}
	parent := make(map[string]int, len(a.head.entries))
	for i, entry := range a.head.entries {
		key := entry.Path
		if a.Ecosystem == cidelta.EcosystemComposer {
			key = entry.Name
		}
		parent[key] = i + 1
	}
	for _, m := range missing {
		if named[m.Name] {
			continue
		}
		const gap = "unnamed_required_missing"
		a.Holds = append(a.Holds, gap)
		a.ConstraintIssues = append(a.ConstraintIssues, constraintIssue{gap, parent[m.Parent], m.Section})
	}
	slices.SortFunc(a.ConstraintIssues, func(l, r constraintIssue) int {
		return cmp.Or(cmp.Compare(l.Entry, r.Entry), strings.Compare(l.Reason, r.Reason), strings.Compare(l.Section, r.Section))
	})
	a.ConstraintIssues = slices.Compact(a.ConstraintIssues)
}

func (a *campaignRun) checkResolved(ctx context.Context, r Runner, o options, policies []relais.Policy) error {
	o = maps.Clone(o)
	o["head"] = filepath.Join(o["candidate"], lockName(a.Ecosystem))
	named := make(map[string]bool, len(policies))
	for i, p := range policies {
		named[p.Name] = true
		t := &a.Targets[i]
		p.To = t.Choice.Selected()
		if p.To == "" {
			if why := a.unselectedChange(ctx, o, p.Name); why != "" {
				t.Reasons = append(t.Reasons, why)
				a.Holds = append(a.Holds, "unselected_target_changed")
			}
			continue
		}
		var d decision
		var err error
		if a.Scope == "subset" {
			var sub composerComparison
			sub, err = r.compareComposerPolicy(ctx, o, p)
			d = sub.decision
		} else {
			d, err = r.compare(ctx, o, p, nil)
		}
		if err != nil {
			return err
		}
		if d.BaseSHA256 != a.BaseSHA256 || d.HeadSHA256 != a.HeadSHA256 ||
			d.Snapshot != "" && (d.Snapshot != a.Snapshot || d.KeyID != a.KeyID) {
			return errors.New("campaign inputs changed during recheck, retry")
		}
		if a.head.index.Version(p.Name) != p.To || d.Target.Status != relais.TargetPresent {
			t.Reasons = append(t.Reasons, "selected_target_not_verified")
		}
		resolved := a.constraints(ctx, o, a.head, p.Name, p.To)
		if why := relais.ResolvedConstraintGap(a.Ecosystem, resolved, p.To, nil); why != "" {
			t.Reasons = append(t.Reasons, why)
		}
		if len(t.Reasons) > 0 {
			a.Holds = append(a.Holds, "selected_target_mismatch")
		}
		t.Recheck = &d
	}
	a.checkUnnamed(ctx, o, named)
	if a.Renovate != nil {
		a.Renovate.OtherChanges = a.otherChanges(named)
	}
	if len(a.Holds) == 0 {
		return nil
	}
	slices.Sort(a.Holds)
	a.Holds = slices.Compact(a.Holds)
	// All rows describe the same candidate. A mismatch on the last row
	// must also invalidate the first row's readiness and any age credit.
	for i, p := range policies {
		d := a.Targets[i].Recheck
		if d == nil || d.Status == relais.StatusBlocked {
			continue
		}
		p.To = a.Targets[i].Choice.Selected()
		d.Coverage = append(d.Coverage, d.Reasons...)
		var err error
		d.Report, err = relais.Incomplete(p, r.Origin.Clock(), "resolved_project_mismatch")
		if err != nil {
			return err
		}
		d.Measurements, err = relais.Measure(d.Report, d.BaseSHA256, nil)
		if err != nil {
			return err
		}
	}
	return nil
}
