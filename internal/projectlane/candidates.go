package projectlane

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A refusal that is about a version comes with the versions that would pass in
// its place, so that nobody has to look for one, or wait for the operator, to
// go on. The versions are judged by Decide itself, each in the place of the
// refused one, on evidence that needs no new resolution. The resolution can
// still bring something else: the command that asks for one is judged like any
// other.

// Refused is a version a decision refused, and what can take its place.
type Refused struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Direct: the project itself names the package. Has is the version it has
	// before the command, "" for none.
	Direct bool   `json:"direct"`
	Has    string `json:"has,omitempty"`
	// BroughtBy are the packages the project names that this one comes with.
	BroughtBy []Bringer `json:"brought_by,omitempty"`
	// Passing are the versions that pass, the newest first, and Next the one
	// that passes soonest by waiting when none does now.
	Passing []Candidate `json:"passing"`
	Next    *Candidate  `json:"next,omitempty"`
	// Unread: the versions of the package could not be read.
	Unread bool `json:"unread,omitempty"`
}

// Bringer is a package the project names, through which another one comes.
type Bringer struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Without is the version the project had before the command, when the
	// refused version did not come with it.
	Without string `json:"without,omitempty"`
}

// Candidate is a version judged in the place of a refused one.
type Candidate struct {
	Version   string `json:"version"`
	Published string `json:"published,omitempty"`
	AgeDays   int    `json:"age_days"`
	// Installable is when it leaves the cooldown, "" for one that passes now.
	Installable  string `json:"installable,omitempty"`
	CrossesMajor bool   `json:"crosses_major"`
	// Fixes are the advisories of the version the project has that this one is
	// without, Keeps how many stay, and BelowHigh how many it adds that refuse
	// nothing: below high, or of low impact in a development dependency.
	Fixes     []string `json:"fixes"`
	Keeps     int      `json:"keeps"`
	BelowHigh int      `json:"below_high"`
	// Command asks for it, "" when the manager has no command that does.
	Command string `json:"command,omitempty"`
}

const (
	maxCandidates = 5
	// Of a package with hundreds of versions the last ones of each of the last
	// major versions are judged.
	maxPerMajor = 10
	maxMajors   = 6
)

// Shortlist picks the versions worth judging in the place of a refused one,
// the newest first, the refused one among them: it can pass by waiting. has is
// the version the project has. Nothing below it is proposed, and no prerelease
// unless one was refused.
func (e Ecosystem) Shortlist(versions []string, refused, has string) (short []string) {
	early := e.parts(refused).stage < 0
	for _, v := range versions {
		if v != refused && e.ValidVersion(v) && (early || e.parts(v).stage >= 0) && (has == "" || e.Compare(v, has) > 0) {
			short = append(short, v)
		}
	}
	short = append(short, refused)
	slices.SortFunc(short, func(a, b string) int { return e.Compare(b, a) })
	short = slices.Compact(short)
	near := []string{e.major(refused), e.major(cmp.Or(has, refused))}
	count := map[string]int{}
	return slices.DeleteFunc(short, func(v string) bool {
		major := e.major(v)
		if count[major] == 0 && len(count) >= maxMajors && !slices.Contains(near, major) {
			return true
		}
		count[major]++
		return count[major] > maxPerMajor && v != refused
	})
}

// InPlace judges each release in the place of a refused artifact: the project
// keeps everything else. in is the input of the decision that refused it, with
// the evidence about the releases added. releases are the shortlist with the
// publish times.
func InPlace(in Input, refused Identity, has string, releases []ReleaseReading) (passing []Candidate, next *Candidate) {
	eco := in.Target.ecosystem()
	in.Baseline.Occurrences = slices.DeleteFunc(slices.Clone(in.Baseline.Occurrences), func(o Occurrence) bool { return o.Name != refused.Name || !o.Public })
	place := slices.DeleteFunc(slices.Clone(in.Target.Occurrences), func(o Occurrence) bool { return o.Identity() != refused || !o.Public || o.covered() })
	in.Bundles, in.Confirmations, in.Evidence.Acceptances, in.Evidence.Answered = nil, Confirmations{}, nil, nil
	if len(place) == 0 || in.Releases == nil {
		return nil, nil
	}
	reference := cmp.Or(has, refused.Version)
	for _, release := range releases {
		at := in
		at.Target.Occurrences = slices.Clone(place)
		for i := range at.Target.Occurrences {
			at.Target.Occurrences[i].Version, at.Target.Occurrences[i].Integrity = release.Version, ""
		}
		release.Root = true // the command that asks for it names it
		reading := *in.Releases
		reading.Identities = []ReleaseReading{release}
		at.Releases = &reading
		report := Decide(at)
		found := candidate(report, release, in.Releases.Now)
		if found == nil {
			continue
		}
		found.CrossesMajor = eco.major(release.Version) != eco.major(reference)
		if found.Installable == "" {
			passing = append(passing, *found)
		} else if next == nil || found.Installable < next.Installable {
			next = found
		}
	}
	if len(passing) > 0 {
		next = nil
	}
	return eco.nearest(passing, refused.Version, reference), next
}

// candidate reads the report of a version in the place of another, nil when
// waiting alone does not make it pass.
func candidate(report Report, release ReleaseReading, now string) *Candidate {
	if len(report.Malice) > 0 || len(report.Coverage) > 0 {
		return nil
	}
	found := Candidate{Version: release.Version, Fixes: []string{}, Keeps: len(report.Advisories.AlreadyPresent)}
	for _, a := range report.Advisories.Introduced {
		if a.Class != AdvisoryBelowHigh && a.Class != AdvisoryDevelopment {
			return nil
		}
		found.BelowHigh++
	}
	for _, a := range report.Advisories.Fixed {
		found.Fixes = append(found.Fixes, a.ID)
	}
	if published, err := time.Parse(time.RFC3339, release.Published); err == nil {
		found.Published = published.UTC().Format(time.RFC3339Nano)
		if at, err := time.Parse(time.RFC3339, now); err == nil {
			found.AgeDays = max(0, int(at.Sub(published)/day))
		}
	}
	if len(report.Cooldown.Waits) > 0 {
		found.Installable = report.Cooldown.Waits[0].Installable
	}
	return &found
}

// nearest keeps a handful: the best one of the major version the project is
// on, the best one of the major version that was asked for, then the newest.
func (e Ecosystem) nearest(passing []Candidate, refused, reference string) []Candidate {
	var order []Candidate
	for _, major := range []string{e.major(reference), e.major(refused)} {
		if at := slices.IndexFunc(passing, func(c Candidate) bool { return e.major(c.Version) == major }); at >= 0 {
			order = append(order, passing[at])
		}
	}
	order = append(order, passing...)
	kept := []Candidate{}
	for _, c := range order {
		if len(kept) < maxCandidates && !slices.ContainsFunc(kept, func(k Candidate) bool { return k.Version == c.Version }) {
			kept = append(kept, c)
		}
	}
	slices.SortFunc(kept, func(a, b Candidate) int { return e.Compare(b.Version, a.Version) })
	return kept
}

// Best is the version to try first: the newest one that stays in the major
// version, else the newest.
func (r Refused) Best() *Candidate {
	for i := range r.Passing {
		if !r.Passing[i].CrossesMajor {
			return &r.Passing[i]
		}
	}
	if len(r.Passing) > 0 {
		return &r.Passing[0]
	}
	return nil
}

// --- where a package comes from ---------------------------------------------------

// Naming is one way the project names a package: from a workspace, "" for the
// project itself, and under another name than its own.
type Naming struct{ Dir, Alias string }

// Named are the ways the project itself names an artifact, none for one that
// only comes with others.
func (g Graph) Named(id Identity) (names []Naming) {
	for _, o := range g.Occurrences {
		if o.Identity() != id {
			continue
		}
		for _, dir := range o.namedAt {
			if !slices.Contains(names, Naming{dir, o.Alias}) {
				names = append(names, Naming{dir, o.Alias})
			}
		}
	}
	slices.SortFunc(names, func(a, b Naming) int { return cmp.Or(strings.Compare(a.Dir, b.Dir), strings.Compare(b.Alias, a.Alias)) })
	return names
}

// Bringers are the packages the project names that lead to an artifact, those
// it is nearest to first. before is the graph the command started from.
func (g Graph) Bringers(id Identity, before Graph) (found []Bringer) {
	by := map[string][]int{}
	for i, o := range g.Occurrences {
		for _, need := range o.needs {
			by[need] = append(by[need], i)
		}
	}
	var queue []string
	seen := map[string]bool{}
	for _, o := range g.Occurrences {
		if o.Identity() == id {
			queue, seen[o.Path] = append(queue, o.Path), true
		}
	}
	held := slices.Contains(before.Identities(), id)
	for ; len(queue) > 0; queue = queue[1:] {
		for _, i := range by[queue[0]] {
			o := g.Occurrences[i]
			if seen[o.Path] {
				continue
			}
			seen[o.Path] = true
			if len(o.namedAt) == 0 {
				queue = append(queue, o.Path)
				continue
			}
			b := Bringer{Name: o.Name, Version: o.Version}
			if has := before.Has(o); !held && has != o.Version {
				b.Without = has
			}
			if !slices.Contains(found, b) {
				found = append(found, b)
			}
		}
	}
	return found
}

// Has is the version a graph has in the place of an occurrence of another one:
// at the same path, else the highest one of the name that the project had below
// it. "" for none.
func (g Graph) Has(of Occurrence) string {
	eco, best := g.ecosystem(), ""
	for _, o := range g.Occurrences {
		switch {
		case o.Name != of.Name || o.covered():
		case o.Path == of.Path:
			return o.Version
		case best == "",
			eco.Compare(o.Version, of.Version) <= 0 && (eco.Compare(o.Version, best) > 0 || eco.Compare(best, of.Version) > 0):
			best = o.Version
		}
	}
	return best
}

// --- the order of versions -----------------------------------------------------

// parts are a version ready to compare: its numbers, whether it comes before
// the release of those numbers (-1), is it (0) or comes after it (1), and what
// says so. The order serves proposals alone. Nothing is accepted by it.
type parts struct {
	numbers []string
	stage   int
	rest    string
}

var (
	versionParts = regexp.MustCompile(`\A[vV]?(?:[0-9]+!)?([0-9]+(?:\.[0-9]+)*)([^+]*)(?:\+.*)?\z`)
	afterRelease = regexp.MustCompile(`\A(?:post|patch|pl|p)[.-]?[0-9]*\z`)
	runs         = regexp.MustCompile(`[0-9]+|[^0-9]+`)
)

func (e Ecosystem) parts(version string) parts {
	found := versionParts.FindStringSubmatch(version)
	if found == nil {
		return parts{stage: -1, rest: version}
	}
	p := parts{numbers: strings.Split(found[1], "."), rest: strings.ToLower(strings.TrimLeft(found[2], "._-"))}
	switch {
	case p.rest == "":
	case e.Name == "composer" && p.rest == "stable":
		p.rest = ""
	case e.Name != npm && e.Name != "cargo" && e.Name != "go" && afterRelease.MatchString(p.rest):
		p.stage = 1
	default:
		p.stage = -1
	}
	return p
}

func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// Compare orders two versions of the ecosystem.
func (e Ecosystem) Compare(a, b string) int {
	x, y := e.parts(a), e.parts(b)
	for i := range max(len(x.numbers), len(y.numbers)) {
		if c := compareNumbers(x.number(i), y.number(i)); c != 0 {
			return c
		}
	}
	if c := cmp.Compare(x.stage, y.stage); c != 0 {
		return c
	}
	return cmp.Or(slices.CompareFunc(runs.FindAllString(x.rest, -1), runs.FindAllString(y.rest, -1), func(a, b string) int {
		if strings.Trim(a+b, "0123456789") == "" {
			return compareNumbers(a, b)
		}
		return strings.Compare(a, b)
	}), strings.Compare(a, b))
}

func (p parts) number(i int) string {
	if i < len(p.numbers) {
		return p.numbers[i]
	}
	return "0"
}

// SameMajor applies the proposal boundary, including the minor before 1.0.
// Callers validate the two releases in their ecosystem first.
func (e Ecosystem) SameMajor(a, b string) bool { return e.major(a) == e.major(b) }

// major is what a version shares with those that promise not to break it: the
// first number, and the second one too before 1.0.
func (e Ecosystem) major(version string) string {
	p := e.parts(version)
	if first := strings.TrimLeft(p.number(0), "0"); first != "" {
		return first
	}
	return "0." + p.number(1)
}
