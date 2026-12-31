package sas

import (
	"context"
	"errors"
	"time"

	"github.com/superbiche/safe/internal/cidelta"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

const (
	noParent      = "npm_parent_unavailable"
	noOptionalPin = "npm_optional_not_exact"
	platformGap   = "npm_platform_unverified"
)

func (t Target) installKey() string {
	if t.NPMInstallAs != "" {
		return t.NPMInstallAs
	}
	return t.Name
}

// A moving watch and a pinned launcher can coexist. Only the exact
// parent request named by the operator supplies this payload's version.
func (t Target) watchRef() string {
	if t.Version == "" {
		return t.Name
	}
	return t.Name + "@" + t.Version
}

// The watch has already passed Check. Each selected key has one ordinary
// parent. A registry response can supply a version, never a new package name.
func (w Watch) optionals() map[int][]int {
	parents := make(map[string]int)
	for i, t := range w.Public {
		if t.NPMOptionalOf == "" {
			parents[t.watchRef()] = i
		}
	}
	children := make(map[int][]int)
	for i, t := range w.Public {
		if t.NPMOptionalOf != "" {
			root := parents[t.NPMOptionalOf]
			children[root] = append(children[root], i)
		}
	}
	return children
}

func companionPin(parent Artifact, child Target, version string) bool {
	return projectlane.StrictVersion(version) && (child.Name != parent.Name || version != parent.Version)
}

// Require the verified parent in this same snapshot and retain its exact
// declaration even if the child archive has yet to appear.
func (s Snapshot) checkOptionals(w Watch) error {
	bad := errors.New("inconsistent npm optional dependency evidence")
	for _, r := range s.Results {
		if r.Request.NPMOptionalOf == "" && (r.NPMOptionalVersion != "" || r.Gap == noParent || r.Gap == noOptionalPin) {
			return bad
		}
	}
	type key struct {
		parent    projectlane.Identity
		installAs string
	}
	pins := make(map[key]projectlane.Identity)
	for i, children := range w.optionals() {
		parent := s.Results[i].Artifact
		for _, j := range children {
			r := s.Results[j]
			switch {
			case parent == nil:
				if r.NPMOptionalVersion != "" || r.Artifact != nil || r.Gap != noParent {
					return bad
				}
			case r.NPMOptionalVersion == "":
				if r.Artifact != nil || r.Gap != noOptionalPin {
					return bad
				}
			default:
				if !companionPin(*parent, r.Request, r.NPMOptionalVersion) || r.Gap == noParent || r.Gap == noOptionalPin ||
					r.Artifact != nil && r.Artifact.Version != r.NPMOptionalVersion {
					return bad
				}
				// Moving and pinned parents can converge on the same release.
				k := key{releaseID(parent), r.Request.installKey()}
				id := projectlane.Identity{Name: r.Request.Name, Version: r.NPMOptionalVersion}
				if previous, ok := pins[k]; ok && previous != id {
					return bad
				}
				pins[k] = id
			}
		}
	}
	return nil
}

// One worker owns the entire group and can resolve its children without
// a second read of mutable registry metadata. No other worker writes them.
func (o Origin) lookupGroup(ctx context.Context, s Snapshot, i int, children []int, start time.Time, limited func() bool) error {
	parent := &s.Results[i]
	if len(children) == 0 {
		return o.resolveOne(ctx, s.Ecosystem, parent, "", start)
	}
	requested := make([]catalog.NPMOptional, len(children))
	for k, j := range children {
		child := &s.Results[j]
		requested[k] = catalog.NPMOptional{Name: child.Request.Name, As: child.Request.NPMInstallAs}
	}
	var a Artifact
	var versions []string
	var err error
	if o.LookupOptionals != nil {
		a, versions, err = o.LookupOptionals(ctx, parent.Request, requested, start)
	} else if o.Lookup != nil {
		err = catalog.ErrUnsupported
	} else {
		req := catalog.Request{Ecosystem: s.Ecosystem, Name: parent.Request.Name, Version: parent.Request.Version, NPMPlatform: s.Platform}
		var release catalog.Release
		release, versions, err = catalog.LookupNPMOptionals(ctx, req, start, requested)
		a = Artifact(release)
	}
	if err != nil || !a.valid(s.Ecosystem, parent.Request, start) || len(versions) != len(children) {
		if ctx.Err() == nil {
			parent.Gap = releaseGap(err)
		}
		return err
	}
	parent.Artifact = &a
	for k, j := range children {
		child := &s.Results[j]
		child.Gap = noOptionalPin
		if companionPin(a, child.Request, versions[k]) {
			child.Gap = ""
			child.NPMOptionalVersion = versions[k]
		}
	}
	for _, j := range children {
		if ctx.Err() != nil || limited() {
			break
		}
		child := &s.Results[j]
		if child.NPMOptionalVersion == "" {
			continue
		}
		if err := o.resolveOne(ctx, s.Ecosystem, child, s.Platform, start); errors.Is(err, catalog.ErrRateLimited) {
			return err
		}
	}
	return nil
}

func (o Origin) resolveOne(ctx context.Context, eco string, r *Result, platform string, start time.Time) error {
	target := r.Request
	if r.NPMOptionalVersion != "" {
		target.Version = r.NPMOptionalVersion
	}
	a, err := o.lookup(ctx, eco, target, platform, start)
	if err != nil && ctx.Err() != nil {
		return err
	}
	if err != nil || !a.valid(eco, target, start) {
		r.Gap = releaseGap(err)
		return err
	}
	r.Artifact = &a
	return nil
}

// An install alias can be locally blocked even though the public registry
// and advisory databases know the release only by its actual package name.
func (s Snapshot) aliases() map[projectlane.Identity][]string {
	var byID map[projectlane.Identity][]string
	for _, r := range s.Results {
		if r.Artifact == nil || r.Request.NPMInstallAs == "" {
			continue
		}
		if byID == nil {
			byID = make(map[projectlane.Identity][]string)
		}
		key := releaseID(r.Artifact)
		byID[key] = append(byID[key], r.Request.NPMInstallAs)
	}
	return byID
}

func checkLocalBlocks(blocked LocalBlock, eco string, id projectlane.Identity, aliases map[projectlane.Identity][]string) (bool, error) {
	if hit, err := blocked(eco, id.Name); err != nil || hit {
		return hit, err
	}
	for _, name := range aliases[id] {
		if hit, err := blocked(eco, name); err != nil || hit {
			return hit, err
		}
	}
	return false, nil
}

func (s Snapshot) checkAliasBlocks(blocked LocalBlock, indices map[projectlane.Identity]int, signals []cidelta.SignalReadings) {
	for id, names := range s.aliases() {
		reading := &signals[indices[id]].Blocklist
		for _, name := range names {
			var hit bool
			var err error
			if blocked != nil {
				hit, err = blocked(s.Ecosystem, name)
			}
			if blocked == nil || err != nil {
				reading.Status, reading.Reason = cidelta.CoverageMissing, "npm install key blocklist unavailable"
			} else if hit && !reading.Matched {
				reading.Matched = true
				reading.Reasons = append([]string{"blocked_install_alias"}, reading.Reasons...)
			}
		}
	}
}

// NPMGroup summarizes only the explicitly watched archives. It carries no
// install decision and makes no claim about the full dependency closure.
type NPMGroup struct {
	Requested        int    `json:"requested"`
	Observed         int    `json:"observed"`
	Checks           string `json:"checks"`
	HasFindings      bool   `json:"has_findings"`
	CoverageComplete bool   `json:"coverage_complete"`
	NormalAgeAt      string `json:"normal_age_at,omitempty"`
}

// OptionalPackages maps each launcher to the result indices of the
// companions requested for it. A moving watch may converge on an exact
// pin. Both then describe the same launcher, irrespective of watch order.
func (s Snapshot) OptionalPackages() map[int][]int {
	var w Watch
	for _, item := range s.Results {
		w.Public = append(w.Public, item.Request)
	}
	groups := w.optionals()
	if len(groups) == 0 {
		return nil
	}
	byID := make(map[projectlane.Identity][]int)
	missing := make(map[projectlane.Identity][]int)
	for i, r := range s.Results {
		if len(groups[i]) == 0 {
			continue
		}
		if r.Artifact != nil {
			key := releaseID(r.Artifact)
			byID[key] = append(byID[key], groups[i]...)
		} else {
			missing[projectlane.Identity{Name: r.Request.Name, Version: r.Request.Version}] = groups[i]
		}
	}
	for i, r := range s.Results {
		if r.Artifact == nil || r.Request.NPMOptionalOf != "" {
			continue
		}
		key := releaseID(r.Artifact)
		members := byID[key]
		// If a moving lookup failed, any exact request for this name
		// could be that release. A failed pin concerns only its version.
		// Inherit missing checks, never a pin or an archive from another
		// release. An independent request for the same key suffices.
		type pair struct{ name, installAs string }
		covered := map[pair]bool{}
		for _, j := range members {
			t := s.Results[j].Request
			covered[pair{t.Name, t.installKey()}] = true
		}
		for _, ref := range []projectlane.Identity{key, {Name: key.Name}} {
			for _, j := range missing[ref] {
				t := s.Results[j].Request
				if !covered[pair{t.Name, t.installKey()}] {
					members = append(members, j)
				}
			}
		}
		if len(members) > 0 {
			groups[i] = members
		}
	}
	return groups
}

func (r *Report) summarizeOptionals() {
	for root, children := range r.Snapshot.OptionalPackages() {
		g := &NPMGroup{Requested: 1 + len(children), CoverageComplete: true}
		blocked := false
		for _, i := range append(children, root) {
			c := r.Candidates[i]
			if r.Snapshot.Results[i].Artifact != nil {
				g.Observed++
			}
			g.CoverageComplete = g.CoverageComplete && len(c.CoverageGaps) == 0
			g.HasFindings = g.HasFindings || c.HasFindings
			blocked = blocked || c.Checks == "blocked"
			g.NormalAgeAt = max(g.NormalAgeAt, c.EligibleAt)
		}
		if g.Observed != g.Requested {
			g.NormalAgeAt = ""
		}
		switch {
		case blocked:
			g.Checks = "blocked"
		case g.HasFindings:
			g.Checks = "findings"
		case !g.CoverageComplete:
			g.Checks = "incomplete"
		default:
			g.Checks = "complete"
		}
		r.Candidates[root].NPMGroup = g
	}
}
