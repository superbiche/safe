package relais

import (
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/relais/ranges"
	"github.com/superbiche/safe/internal/relais/requirements"
)

// An Option is already screened against the measured installation. The
// project constraints can narrow that set, never promote a refused version.
type Option struct {
	Screening
	Version  string   `json:"version"`
	Excluded []string `json:"excluded"`
}

// Choice is a proposal for a resolver. A future release needs a fresh
// selection at its due date. No selection means no request to resolve.
type Choice struct {
	Normal    string   `json:"normal,omitempty"`
	Expedited string   `json:"expedited,omitempty"`
	Next      string   `json:"next,omitempty"`
	NextAt    string   `json:"next_at,omitempty"`
	Options   []Option `json:"options"`
}

func (c Choice) Selected() string {
	if c.Normal != "" {
		return c.Normal
	}
	return c.Expedited
}

// Choose prefers an aged fix over an exception. For an advisory make
// the smallest compatible change (the usual Renovate security strategy).
// For routine maintenance take the newest compatible stable release.
func Choose(p Policy, req requirements.Requirements, candidates []Option, updatePins bool) Choice {
	eco, _ := projectlane.EcosystemOf(p.Ecosystem)
	out := Choice{Options: append([]Option{}, candidates...)}
	slices.SortFunc(out.Options, func(a, b Option) int {
		order := eco.Compare(a.Version, b.Version)
		if p.Advisory == "" {
			return -order
		}
		return order
	})
	for i := range out.Options {
		c := &out.Options[i]
		c.Excluded = sortedUnique(append(exclusions(p, req, c.Version, updatePins), c.Excluded...))
		if len(c.Excluded) != 0 || c.NormalAgeAt == "" {
			continue
		}
		if c.Status == NeedsDelta && !c.BeforeCooldown && out.Normal == "" {
			out.Normal = c.Version
		}
		if !c.BeforeCooldown || (c.Status != NeedsDelta && c.Status != StatusWaiting) {
			continue
		}
		if out.NextAt == "" || c.NormalAgeAt < out.NextAt {
			out.Next, out.NextAt = c.Version, c.NormalAgeAt
		}
		if c.Status == NeedsDelta && p.Advisory != "" && !p.Enforce &&
			(p.Tier == TierEmergency || p.Tier == TierImmediate) &&
			slices.Contains(c.Reasons, "potential_security_fix") && out.Expedited == "" {
			out.Expedited = c.Version
		}
	}
	if out.Normal != "" {
		out.Expedited = ""
	}
	return out
}

func exclusions(p Policy, req requirements.Requirements, version string, updatePins bool) []string {
	eco := p.Ecosystem
	if !ranges.Stable(eco, p.From) || !ranges.Stable(eco, version) {
		return []string{"stable_release_required"}
	}
	match := func(expr, v string) bool {
		yes, known := ranges.Match(eco, expr, v)
		return known && yes
	}
	// Composer tags such as v2.4.0 and 2.4.0 share precedence. Their
	// spelling still matters when binding an archive to the proposed lock.
	e, _ := projectlane.EcosystemOf(eco)
	if e.Compare(version, p.From) <= 0 || (eco == "composer" && match(p.From, version)) {
		return []string{"not_an_upgrade"}
	}
	why := []string{}
	if !e.SameMajor(version, p.From) {
		why = append(why, "major_upgrade_required")
	}
	if req.Issue != "" {
		return append(why, req.Issue)
	}
	if len(req.Root) == 0 && len(req.Require) == 0 {
		return append(why, "no_project_requirement")
	}
	restrict := func(expr string, conflict bool, reason string) {
		old, known := ranges.Match(eco, expr, p.From)
		next, ok := ranges.Match(eco, expr, version)
		switch {
		case !known || !ok:
			why = append(why, "unsupported_constraint")
		case old == conflict:
			why = append(why, "installed_constraint_mismatch")
		case next == conflict:
			why = append(why, reason)
		}
	}
	for _, r := range req.Root {
		if _, pin := ranges.Pin(eco, r.Expression); pin && match(r.Expression, p.From) {
			if !updatePins {
				why = append(why, "root_pin_change_required")
			}
			continue
		}
		restrict(r.Expression, false, "outside_root_constraint")
	}
	for _, expr := range req.Require {
		restrict(expr, false, "outside_parent_constraint")
	}
	for _, expr := range req.Conflict {
		restrict(expr, true, "project_conflict")
	}
	return why
}

// A root edit can change an exact pin only. Preserve the project's spelling
// of an optional Composer v prefix independently of the signed release tag.
func UpdatedPin(eco, expression, version string) string {
	old, ok := ranges.Pin(eco, expression)
	if !ok {
		return expression
	}
	if eco == "composer" {
		version = strings.TrimPrefix(version, "v")
		if strings.HasPrefix(old, "v") {
			version = "v" + version
		}
	}
	return strings.Replace(expression, old, version, 1)
}

// ResolvedConstraintGap checks every requirement for a selected target.
// Only an unchanged resident can supply previous requirements. In that
// case check each added restriction separately, so a pre-existing gap
// cannot hide a new incompatible parent or conflict.
func ResolvedConstraintGap(eco string, req requirements.Requirements, version string, previous *requirements.Requirements) string {
	first, _ := constraintGaps(eco, req, version, previous)
	return first
}

// UnnamedConstraintGap reports a batch hold without disclosing names from
// outside the campaign. Do not label an unsupported range as a conflict.
func UnnamedConstraintGap(eco string, req requirements.Requirements, version string, previous *requirements.Requirements) string {
	first, mismatch := constraintGaps(eco, req, version, previous)
	if mismatch && req.Issue != requirements.IssueOverride {
		return "unnamed_constraint_mismatch"
	}
	if first != "" {
		return "unnamed_constraint_unverified"
	}
	return ""
}

// Preserve the first reason for named targets. Continue past unknown
// expressions so an independent, provable mismatch remains visible.
func constraintGaps(eco string, req requirements.Requirements, version string, previous *requirements.Requirements) (first string, mismatch bool) {
	var old requirements.Requirements
	if previous != nil {
		old = *previous
	}
	if req.Issue != "" && req.Issue != old.Issue {
		first = req.Issue
	} else if len(req.Root)+len(req.Require) == 0 &&
		(previous == nil || len(old.Root)+len(old.Require) != 0) {
		first = "no_project_requirement"
	}
	check := func(expression, reason string, conflict bool) {
		matches, known := ranges.Match(eco, expression, version)
		if known && matches != conflict {
			return
		}
		if first == "" {
			first = reason
		}
		mismatch = mismatch || known
	}
	for _, root := range req.Root {
		if !slices.Contains(old.Root, root) {
			check(root.Expression, "resolved_root_constraint_mismatch", false)
		}
	}
	// The index returns sorted, distinct parent expressions.
	for _, expr := range req.Require {
		if _, seen := slices.BinarySearch(old.Require, expr); !seen {
			check(expr, "resolved_parent_constraint_mismatch", false)
		}
	}
	for _, expr := range req.Conflict {
		if _, seen := slices.BinarySearch(old.Conflict, expr); !seen {
			check(expr, "resolved_project_conflict", true)
		}
	}
	return first, mismatch
}
