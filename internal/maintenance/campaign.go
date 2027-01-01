package maintenance

import (
	"context"
	"errors"
	"maps"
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
	SchemaVersion      int              `json:"schema_version"`
	Mode               string           `json:"mode"`
	Authority          string           `json:"authority"`
	Prompts            int              `json:"observer_prompts"`
	State              string           `json:"state"`
	Stage              string           `json:"stage"`
	Scope              string           `json:"scope"`
	Ecosystem          string           `json:"ecosystem"`
	BaseSHA256         string           `json:"base_sha256,omitempty"`
	ManifestSHA256     string           `json:"manifest_sha256,omitempty"`
	CandidatesSHA256   string           `json:"candidates_sha256,omitempty"`
	HeadSHA256         string           `json:"head_sha256,omitempty"`
	HeadManifestSHA256 string           `json:"head_manifest_sha256,omitempty"`
	Snapshot           string           `json:"snapshot_sha256,omitempty"`
	KeyID              string           `json:"key_id,omitempty"`
	ExpiresAt          string           `json:"expires_at,omitempty"`
	Holds              []string         `json:"holds"`
	Targets            []campaignTarget `json:"targets"`
	Resolution         *resolution      `json:"resolution,omitempty"`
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
	a.checkBlocks(r.Blocked)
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
	if len(a.Holds) == 0 && a.Stage == "recheck" {
		if !manifestMatches(a.base.manifest, a.head.manifest, requests) {
			a.Holds = append(a.Holds, "candidate_manifest_mismatch")
		}
		if err := a.checkResolved(ctx, r, o, policies); err != nil {
			return campaignReport{}, err
		}
	}
	if len(a.Holds) == 0 && a.Stage == "selection" && len(requests) > 0 {
		a.Resolution = &resolution{RecheckRequired: true, Requests: requests, Renovate: lookupRules(eco, requests)}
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
func (a *campaignRun) checkBlocks(blocked sas.LocalBlock) {
	known := map[projectlane.Identity]bool{}
	for _, c := range a.feed.Candidates {
		if c.Checks == "blocked" {
			known[projectlane.Identity{Name: c.Name, Version: c.Version}] = true
		}
	}
	for _, raw := range [][]byte{a.base.lock, a.head.lock} {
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
	options := make([]relais.Option, 0, len(candidates))
	for _, c := range candidates {
		option := relais.Option{Screening: c.Screening, Version: c.Version}
		if a.shortlist != nil && !a.shortlist[p.Name][c.Version] {
			option.Excluded = []string{"outside_campaign"}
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
		if needsArchives && !stagedPair(o["archives"], a.release(p.Name, p.From), artifact) {
			t.Reasons = append(t.Reasons, "unverified_staged_archives")
			t.Choice.Normal, t.Choice.Expedited = "", ""
			return t, nil, nil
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

func stagedPair(dir string, old, next *sas.Artifact) bool {
	if dir == "" || old == nil || next == nil {
		return false
	}
	root, err := openPrivateDirectory(dir, "staged archives")
	if err != nil {
		return false
	}
	defer root.Close()
	return catalog.CheckArchive(root, catalog.Release(*old)) == nil && catalog.CheckArchive(root, catalog.Release(*next)) == nil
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
	} else if out.Direct {
		// An npm install operand for a transitive package would promote it to
		// a direct dependency. Leave the pin to the existing resolver instead.
		out.Operand = p.Name + "@" + c.Version
	}
	return out
}

func (a *campaignRun) checkResolved(ctx context.Context, r Runner, o options, policies []relais.Policy) error {
	o = maps.Clone(o)
	o["head"] = filepath.Join(o["candidate"], lockName(a.Ecosystem))
	for i, p := range policies {
		t := &a.Targets[i]
		p.To = t.Choice.Selected()
		if p.To == "" {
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
		resolved := a.head.index.For(p.Name)
		if a.base.index.HasContracts(p.Name) || a.head.index.HasContracts(p.Name) {
			resolved = a.contracts(ctx, o, a.head.index, p.Name, p.To)
		}
		if why := relais.ResolvedConstraintGap(p.Ecosystem, resolved, p.To); why != "" {
			t.Reasons = append(t.Reasons, why)
		}
		// An unrelated manifest change can alter the scripts, strategy or
		// installation profile. Do not retain a ready plan on stale premises.
		if d.Status != relais.StatusBlocked && (len(a.Holds) > 0 || len(t.Reasons) > 0) {
			d.Coverage = append(d.Coverage, d.Reasons...)
			d.Report, err = relais.Incomplete(p, r.Origin.Clock(), "resolved_project_mismatch")
			if err != nil {
				return err
			}
			d.Measurements, err = relais.Measure(d.Report, d.BaseSHA256, nil)
			if err != nil {
				return err
			}
		}
		t.Recheck = &d
	}
	return nil
}
