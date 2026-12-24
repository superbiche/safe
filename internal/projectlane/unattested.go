package projectlane

import "slices"

// Some packages have no public record: a branch, a package of a repository
// that is not the public registry, a directory of the project itself. There is
// nothing to read about them, and what a public service says under such a name
// is about another package, or tells it that this one exists.
//
// What the project already takes from the same source is its established shape:
// it is reported and does not gate. What the command brings from a new source
// is missing evidence, which the operator can answer.

// Why an artifact is unattested.
const (
	// UnattestedBranch is a branch in the public registry. It has no publish
	// time and no advisory names it; a record of malware still counts.
	UnattestedBranch = "branch"
	// UnattestedSource is a package of another repository, which the operator
	// did not register as private. Its name is sent nowhere.
	UnattestedSource = "source"
	// UnattestedLocal is a directory of the project: its own code.
	UnattestedLocal = "local"
)

// UnattestedArtifact is one of them in a report.
type UnattestedArtifact struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Origin  string `json:"origin"`
	Why     string `json:"why"`
	// Introduced: the command brings it from a source the project did not use.
	Introduced bool `json:"introduced"`
}

func judgeUnattested(report *Report, target Graph, evidence evidenceIndex) {
	introduced := map[ArtifactKey]bool{}
	for _, item := range report.Difference.Introduced {
		introduced[item.ArtifactKey] = true
	}
	gap := func(o Occurrence, why, cause string) {
		report.Coverage = append(report.Coverage, CoverageGap{Name: o.Name, Version: o.Version, Sides: []string{"target"}, Gap: why, Cause: cause})
	}
	for _, o := range target.Occurrences {
		if o.Unattested == "" {
			continue
		}
		origin := o.Origin
		if name := target.ecosystem().home; name != nil && o.Unattested != UnattestedLocal && name(o.Origin) != "" {
			origin = name(o.Origin)
		}
		item := UnattestedArtifact{Name: o.Name, Version: o.Version, Origin: origin, Why: o.Unattested,
			Introduced: introduced[o.Key()] && !o.Established && o.Unattested != UnattestedLocal}
		if !slices.Contains(report.Unattested, item) {
			report.Unattested = append(report.Unattested, item)
		}
		switch {
		case item.Introduced && o.Unattested == UnattestedBranch:
			gap(o, "it is a development branch, which has no publish time and no advisories", GapUnattested)
		case item.Introduced:
			gap(o, "it comes from "+origin+", which is neither the public registry nor a registered private origin", GapUnattested)
		}
		if o.Unattested == UnattestedBranch {
			if read, ok := evidence[o.Identity()]; !ok || read.Coverage != CoverageComplete {
				why := "no reading of malware records was supplied for this identity"
				if ok {
					why = read.Gap
				}
				gap(o, why, GapAdvisoryReading)
			}
		}
	}
}
