package projectlane

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestTheOrderOfVersionsIsTheEcosystems(t *testing.T) {
	for eco, order := range map[string][]string{
		"npm":      {"0.9.10", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0", "1.0.10", "1.2.0", "10.0.0"},
		"composer": {"v1.0.0-beta2", "1.0.0-RC1", "v1.0.0", "1.0.0-p1", "1.0.1", "v2.0", "2.0.0.1"},
		"go":       {"v0.0.0-20200101000000-abcdefabcdef", "v0.1.0", "v1.0.0-rc.1", "v1.0.0", "v1.10.0"},
	} {
		e, _ := EcosystemOf(eco)
		got := slices.Clone(order)
		slices.Reverse(got)
		slices.SortFunc(got, e.Compare)
		if !slices.Equal(got, order) {
			t.Errorf("%s: %v", eco, got)
		}
	}
}

func TestTheShortlistNeverGoesBackAndTakesNoPrereleaseUnasked(t *testing.T) {
	e, _ := EcosystemOf("npm")
	all := []string{"1.0.0", "1.4.0", "1.5.0", "2.0.0", "2.1.0-rc.1", "2.1.0", "not-a-version"}
	for _, row := range []struct{ refused, has, want string }{
		{"2.1.0", "1.4.0", "2.1.0 2.0.0 1.5.0"},
		{"2.1.0", "", "2.1.0 2.0.0 1.5.0 1.4.0 1.0.0"},
		{"2.1.0-rc.1", "2.0.0", "2.1.0 2.1.0-rc.1"},
	} {
		if got := strings.Join(e.Shortlist(all, row.refused, row.has), " "); got != row.want {
			t.Errorf("%+v: %s", row, got)
		}
	}
	// Twenty majors of thirty versions: the last ones of the last majors, with
	// the major the project is on and the one that was refused.
	all = nil
	for major := 1; major <= 20; major++ {
		for minor := range 30 {
			all = append(all, fmt.Sprintf("%d.%d.0", major, minor))
		}
	}
	short := e.Shortlist(all, "7.3.0", "2.5.0")
	for _, want := range []string{"20.29.0", "15.20.0", "7.29.0", "7.3.0", "2.29.0"} {
		if !slices.Contains(short, want) {
			t.Errorf("%s is missing from %v", want, short)
		}
	}
	if len(short) > 81 || slices.Contains(short, "14.29.0") || slices.Contains(short, "20.19.0") {
		t.Errorf("%d versions: %v", len(short), short)
	}
}

// shelf is a project that has x at 1.0.0, with a high advisory, and a command
// that would put it at 2.0.0, published a day ago.
func shelf() (Input, Identity) {
	graph := func(version string) Graph {
		return Graph{Occurrences: []Occurrence{{Path: "node_modules/x", Name: "x", Version: version, Kind: KindRegistry, Host: DefaultRegistryHost, Public: true,
			descriptor: "https://" + DefaultRegistryHost + "/x/-/x-" + version + ".tgz", namedAt: []string{""}}}}
	}
	reading := func(version string, advisories ...AdvisoryHit) IdentityEvidence {
		return IdentityEvidence{Name: "x", Version: version, Coverage: CoverageComplete, Advisories: advisories}
	}
	old, other := AdvisoryHit{ID: "GHSA-old", Severity: "high"}, AdvisoryHit{ID: "GHSA-new", Severity: "critical"}
	return Input{Baseline: graph("1.0.0"), HasBaseline: true, Target: graph("2.0.0"),
		Evidence: Evidence{SchemaVersion: 1, Policy: Policy{BlockSeverities: []string{"critical"}}, Identities: []IdentityEvidence{
			reading("1.0.0", old), reading("1.1.0", old), reading("1.2.0"), reading("1.3.0", other), reading("1.9.0", AdvisoryHit{ID: "MAL-1", Malware: true, Severity: "critical"}),
			reading("2.0.0", AdvisoryHit{ID: "GHSA-low", Severity: "low"}), {Name: "x", Version: "2.1.0", Coverage: CoverageMissing, Gap: "no answer"}}},
		Releases: &Releases{SchemaVersion: 1, Now: "2026-12-20T00:00:00Z", Policy: ReleasePolicy{CooldownDays: 3, SecurityFix: SecurityFixEnforce}}}, Identity{"x", "2.0.0"}
}

func dates(at map[string]string) (list []ReleaseReading) {
	for version, published := range at {
		list = append(list, ReleaseReading{Name: "x", Version: version, Host: DefaultRegistryHost, Status: ReadingRead, Published: published})
	}
	slices.SortFunc(list, func(a, b ReleaseReading) int { return strings.Compare(b.Version, a.Version) })
	return list
}

func TestOnlyVersionsTheDecisionWouldPassAreProposed(t *testing.T) {
	in, refused := shelf()
	passing, next := InPlace(in, refused, "1.0.0", dates(map[string]string{"1.1.0": "2026-01-01T00:00:00Z", "1.2.0": "2026-02-01T00:00:00Z", "1.3.0": "2026-03-01T00:00:00Z",
		"1.9.0": "2026-03-01T00:00:00Z", "2.0.0": "2026-12-19T00:00:00Z", "2.1.0": "2026-03-01T00:00:00Z"}))
	var got []string
	for _, c := range passing {
		got = append(got, fmt.Sprintf("%s fixes %v keeps %d major %v age %d", c.Version, c.Fixes, c.Keeps, c.CrossesMajor, c.AgeDays))
	}
	want := []string{"1.2.0 fixes [GHSA-old] keeps 0 major false age 322", "1.1.0 fixes [] keeps 1 major false age 353"}
	if !slices.Equal(got, want) || next != nil {
		t.Errorf("%q %+v", got, next)
	}
}

func TestAnAdvisoryOfLowImpactKeepsNoVersionAwayFromADevelopmentDependency(t *testing.T) {
	in, refused := shelf()
	in.Evidence.Identities[3].Advisories[0].LowImpact = true
	on := dates(map[string]string{"1.3.0": "2026-03-01T00:00:00Z"})
	if passing, _ := InPlace(in, refused, "1.0.0", on); len(passing) != 0 {
		t.Errorf("a shipped dependency: %+v", passing)
	}
	for _, graph := range []*Graph{&in.Baseline, &in.Target} {
		graph.Occurrences[0].Dev = true
	}
	if passing, _ := InPlace(in, refused, "1.0.0", on); len(passing) != 1 || passing[0].BelowHigh != 1 {
		t.Errorf("a development dependency: %+v", passing)
	}
}

func TestWithoutAPassingVersionTheFirstOneByWaitingIsNamed(t *testing.T) {
	in, refused := shelf()
	passing, next := InPlace(in, refused, "1.0.0", dates(map[string]string{"1.2.0": "2026-12-18T12:00:00Z", "1.3.0": "2026-03-01T00:00:00Z", "2.0.0": "2026-12-19T00:00:00Z"}))
	if len(passing) != 0 || next == nil || next.Version != "1.2.0" || next.Installable != "2026-12-21T12:00:00Z" {
		t.Errorf("%+v %+v", passing, next)
	}
	// A version of the last days that fixes what the project has passes once
	// the command names it, when the operator exempts such versions.
	in.Releases.Policy.SecurityFix = SecurityFixExempt
	passing, next = InPlace(in, refused, "1.0.0", dates(map[string]string{"1.2.0": "2026-12-18T12:00:00Z", "2.0.0": "2026-12-19T00:00:00Z"}))
	if len(passing) != 2 || !passing[0].CrossesMajor || passing[1].Version != "1.2.0" || next != nil {
		t.Errorf("%+v %+v", passing, next)
	}
	if best := (Refused{Passing: passing}).Best(); best.Version != "1.2.0" {
		t.Errorf("the best version stays in the major version: %+v", best)
	}
	in.Evidence.Blocklist = []BlocklistHit{{Name: "x", Reason: "no"}}
	if passing, next = InPlace(in, refused, "1.0.0", dates(map[string]string{"1.2.0": "2026-01-01T00:00:00Z"})); len(passing) != 0 || next != nil {
		t.Errorf("a blocklisted name: %+v %+v", passing, next)
	}
}

func TestAHandfulKeepsTheMajorVersionsThatMatter(t *testing.T) {
	e, _ := EcosystemOf("npm")
	var passing []Candidate
	for _, v := range []string{"9.2.0", "9.1.0", "9.0.0", "8.1.0", "8.0.0", "7.1.0", "7.0.0", "5.4.0", "5.3.0"} {
		passing = append(passing, Candidate{Version: v})
	}
	var got []string
	for _, c := range e.nearest(passing, "7.2.0", "5.1.0") {
		got = append(got, c.Version)
	}
	if want := []string{"9.2.0", "9.1.0", "9.0.0", "7.1.0", "5.4.0"}; !slices.Equal(got, want) {
		t.Error(got)
	}
}

func TestATransitivePackageNamesWhatBringsIt(t *testing.T) {
	artifact := func(path, name, version string, named []string, needs ...string) Artifact {
		return Artifact{Name: name, Version: version, Path: path, Source: "https://" + DefaultRegistryHost + "/" + name + "/-/" + name + "-" + version + ".tgz", Hash: "sha512-x", NamedBy: named, Needs: needs}
	}
	graph := func(list ...Artifact) Graph {
		g, err := NewGraph("npm", list, Hosts{})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	root := []string{""}
	before := graph(artifact("a", "a", "1.0.0", root), artifact("d", "d", "1.0.0", root))
	after := graph(artifact("a", "a", "2.0.0", root, "b"), artifact("b", "b", "1.0.0", nil, "c"), artifact("c", "c", "1.0.0", nil, "b"), artifact("d", "d", "1.0.0", root, "c"))
	got := after.Bringers(Identity{"c", "1.0.0"}, before)
	if want := []Bringer{{"d", "1.0.0", ""}, {"a", "2.0.0", "1.0.0"}}; !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
	if named := after.Named(Identity{"c", "1.0.0"}); named != nil {
		t.Errorf("%+v", named)
	}
}

func TestTheReportKeepsNoCommandThatNeedsQuotes(t *testing.T) {
	e, _ := EcosystemOf("npm")
	refused := Refused{Name: "x", Version: "2.0.0", Passing: []Candidate{{Version: "1.2.0", Published: "2026-01-01T00:00:00Z", Fixes: []string{}, Command: "npm install x@1.2.0 -w packages/a"}}}
	if !e.goodRefused(refused) {
		t.Error("a sound row")
	}
	refused.Passing[0].Command = "npm install x@1.2.0 '; rm'"
	if e.goodRefused(refused) {
		t.Error("a command with a quote")
	}
}
