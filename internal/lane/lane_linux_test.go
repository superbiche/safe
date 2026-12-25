package lane

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/callerenv"
	"github.com/superbiche/safe/internal/gate"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/releases"
	"github.com/superbiche/safe/internal/roots"
)

// tool is a package manager that does what a test sets.
type tool struct{ startup bool }

func (tool) Tool() string                            { return "tool" }
func (tool) Ecosystem() string                       { return "npm" }
func (tool) Lockfile() string                        { return "package-lock.json" }
func (tool) Manifest() string                        { return "package.json" }
func (tool) Covered() string                         { return "use a form the lane covers" }
func (tool) CoveredProject() string                  { return "registry dependencies" }
func (tool) Route(*Run) *Stop                        { return nil }
func (tool) Read(*Run) *Stop                         { return nil }
func (tool) Resolve(*Run) *Stop                      { return nil }
func (tool) Fetch(r *Run, name, version, dir string) {}
func (tool) Admit(*Run) *Stop                        { return nil }
func (tool) Exact(string) bool                       { return true }
func (tool) Again(_ *Run, picks []Pick) (words []string) {
	words = []string{"tool", "install"}
	for _, pick := range picks {
		if !pick.Direct {
			return nil
		}
		words = append(words, pick.Name+"@"+pick.Version)
	}
	return words
}
func (tool) TreeDir() string             { return "node_modules" }
func (tool) Releases() releases.Registry { return releases.NPM }
func (tool) Graph(_ *Run, lockfile string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	return projectlane.LoadGraph(lockfile, hosts)
}
func (tool) Scripts(r *Run, manifest string, request projectlane.ScriptsRequest) (projectlane.ScriptsReport, error) {
	return projectlane.ReadScriptsFiles(r.Plan.Lockfile, "", manifest, request)
}
func (tool) TreeRecord() string { return "node_modules/.record" }
func (tool) RunScripts(paths []string, _ bool) string {
	return "tool rebuild " + strings.Join(paths, " ")
}
func (tool) RunOwnScripts(member string, _ []string) string { return "tool own " + member }
func (t tool) StartupInput(*Run) bool                       { return t.startup }
func (tool) Publication(*Run) (projectlane.BindRequest, *Stop) {
	return projectlane.BindRequest{}, nil
}

// newRun is a command on a project of its own, with what it said on stderr.
func newRun(t *testing.T, m Manager) (*Run, func() string) {
	t.Helper()
	dir := t.TempDir()
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stderr.Close(); null.Close() })
	project := filepath.Join(dir, "project")
	for _, name := range []string{project, dir + "/cache", dir + "/data", dir + "/scratch"} {
		if err := os.Mkdir(name, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h := &host.Host{Name: "safe", Version: "1", Dir: dir + "/bin", Caller: callerenv.Capture(nil),
		Roots: roots.Roots{Home: dir, Config: dir + "/config", Data: dir + "/data", Cache: dir + "/cache"},
		Stdin: null, Stdout: stderr, Stderr: stderr}
	r := &Run{Gate: gate.New(h), Manager: m, Verb: "install", Project: project, Scratch: dir + "/scratch"}
	r.Storage = Storage{dir + "/data"}
	r.watch()
	t.Cleanup(r.unwatch)
	return r, func() string {
		raw, err := os.ReadFile(stderr.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "init.defaultBranch=main"}, args...)...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// --- what the command names, and where it is installed ---------------------------

func registry(path, name, version string) projectlane.Occurrence {
	return projectlane.Occurrence{Path: path, Name: name, Version: version, Kind: "registry", Public: true}
}

func TestANamedPackageIsTiedToTheEntryItsWorkspaceUses(t *testing.T) {
	graph := projectlane.Graph{Occurrences: []projectlane.Occurrence{
		registry("node_modules/foo", "foo", "1.0.0"),
		registry("packages/alpha/node_modules/foo", "foo", "2.0.0"),
		registry("packages/alpha/deep/node_modules/foo", "foo", "9.0.0"),
		registry("node_modules/bar", "bar", "1.0.0"),
		registry("packages/beta/node_modules/onlybeta", "onlybeta", "3.0.0"),
		{Path: "node_modules/ours", Name: "ours", Version: "1.0.0", Kind: "registry"},
		{Path: "node_modules/linked", Name: "linked", Version: "1.0.0", Kind: "link", Public: true},
	}}
	var installed projectlane.BindReport
	installed.Verification = &projectlane.TreeReport{}
	for _, o := range graph.Occurrences {
		installed.Verification.Present = append(installed.Verification.Present, projectlane.TreePresent{Name: o.Name, Version: o.Version, Path: o.Path})
	}
	alpha, both := []string{"packages/alpha"}, []string{"packages/alpha", "packages/beta"}
	for _, c := range []struct {
		what, name, version string
		targets             []string
		tied, asked         bool
	}{
		{"the workspace's own", "foo", "2.0.0", alpha, true, true},
		{"the hoisted one it hides", "foo", "1.0.0", alpha, false, true},
		{"the hoisted one", "bar", "1.0.0", alpha, true, true},
		{"another workspace's", "onlybeta", "3.0.0", alpha, false, true},
		{"one of the two workspaces", "onlybeta", "3.0.0", both, true, true},
		{"a workspace below a workspace", "foo", "9.0.0", both, false, true},
		{"the root's", "foo", "1.0.0", nil, true, true},
		{"build metadata the lockfile drops", "bar", "1.0.0+build", nil, true, true},
		{"another version", "bar", "2.0.0", nil, false, true},
		{"not a registry artifact", "linked", "1.0.0", nil, false, true},
		{"a private one", "ours", "1.0.0", nil, false, false},
	} {
		tied, untied := Tie(graph, []projectlane.NamedRoot{{Name: c.name, Version: c.version}, {Name: c.name, Version: c.version}}, c.targets)
		if want := c.tied; (len(tied) == 1) != want || (len(untied) == 1) != (c.asked && !want) {
			t.Errorf("%s: tied %v, untied %v", c.what, tied, untied)
		}
		if c.name == "foo" || c.name == "onlybeta" && len(c.targets) == 1 {
			if present(graph, installed, c.targets, c.name, c.version) != c.tied {
				t.Errorf("%s: the tree is not read by the same rule", c.what)
			}
		}
	}
}

// --- the Socket reader's rows ------------------------------------------------------

func TestOnlyOneSoundRowSpeaksForAPackage(t *testing.T) {
	const clear = `{"name":"foo","version":"1.0.0","outcome":"clear","gate_exit":0,"line":"ok","causes":[],"cached":false}`
	const adverse = `{"name":"foo","version":"1.0.0","outcome":"adverse","gate_exit":10,"line":"low score","causes":["socket_low_score"],"cached":false}`
	const causeless = `{"name":"foo","version":"1.0.0","outcome":"adverse","gate_exit":10,"line":"low","causes":[],"cached":false}`
	const other = `{"name":"bar","version":"1.0.0","outcome":"clear","gate_exit":0,"line":"ok","causes":[],"cached":false}`
	for _, c := range []struct {
		what, why     string
		rows          []string
		outcome, line string
		more          string // after the rows
	}{
		{"a whole answer", "", []string{clear}, "clear", "ok", ""},
		{"a finding", "", []string{other, adverse}, "adverse", "low score", ""},
		{"the package twice", "", []string{clear, adverse}, "unavailable", "inconsistently", ""},
		{"an adverse row without a cause", "", []string{causeless}, "unavailable", "inconsistently", ""},
		{"another package only", "", []string{other}, "unavailable", "does not hold this package", ""},
		{"no answer", "ran out of time", nil, "unavailable", "ran out of time", ""},
		{"a member twice", "", []string{clear}, "unavailable", "not one well-formed document", `,"roots":[]`},
	} {
		answer := `{"schema_version":1,"cached_blocks":[],"cache_gap":"","roots":[` + strings.Join(c.rows, ",") + `]` + c.more + `}`
		got := socketResults([]identity{{Name: "foo", Version: "1.0.0"}}, []byte(answer), c.why)
		if len(got) != 1 || got[0].Outcome != c.outcome || !strings.Contains(got[0].Line, c.line) {
			t.Errorf("%s: %+v", c.what, got)
		}
	}
}

func TestAllThatIsIntroducedIsScoredAndNothingPrivate(t *testing.T) {
	private := registry("node_modules/ours", "ours", "1.0.0")
	private.Public = false
	baseline := projectlane.Graph{Occurrences: []projectlane.Occurrence{registry("node_modules/kept", "kept", "1.0.0"), registry("node_modules/moved", "moved", "1.0.0")}}
	target := projectlane.Graph{Occurrences: []projectlane.Occurrence{registry("node_modules/kept", "kept", "1.0.0"), registry("node_modules/moved", "moved", "2.0.0"),
		registry("node_modules/added", "added", "1.0.0"), registry("node_modules/moved/node_modules/added", "added", "1.0.0"), private}}
	got := introducedIdentities(&decision{target: target, difference: projectlane.Diff(baseline, target)})
	if want := []identity{{Name: "added", Version: "1.0.0"}, {Name: "moved", Version: "2.0.0"}}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestWhatSocketSaysIsReportedInAFewLines(t *testing.T) {
	r := &Run{Manager: tool{}}
	row := func(name, outcome, line string, cached bool) projectlane.SocketRootReport {
		return projectlane.SocketRootReport{Name: name, Version: "1.0.0", Outcome: outcome, Line: line, Cached: cached}
	}
	many := []projectlane.SocketRootReport{row("@s/bad", "adverse", "WARN (score=40)", false)}
	for i := range 12 {
		many = append(many, row(fmt.Sprintf("p%02d", i), "rate_limited", "x", false))
	}
	var bad []projectlane.SocketRootReport
	for i, line := range []string{"WARN (score=1)", "WARN (score=2)", "WARN (score=3)", "WARN (high-severity alert: cve)", "WARN (critical vulnerability alert: x)", "WARN (critical supply-chain alert: y)", "WARN (score=4)"} {
		bad = append(bad, row(fmt.Sprintf("b%d", i), "adverse", line, false))
	}
	finding := func(name, line string) string {
		return "socket finding, for information: " + name + "@1.0.0: " + line + " https://socket.dev/npm/package/" + name + "/overview/1.0.0"
	}
	for _, c := range []struct {
		what   string
		socket projectlane.SocketReport
		late   bool
		want   []string
	}{
		{"nothing to score", projectlane.SocketReport{}, false, []string{"socket: the command introduces and names no public package to score"}},
		{"a block came first", projectlane.SocketReport{}, true, []string{"socket: not asked: an established block ended the command first"}},
		{"all scored", projectlane.SocketReport{Roots: []projectlane.SocketRootReport{row("a", "clear", "PASS", true)}, Introduced: []projectlane.SocketRootReport{row("b", "clear", "PASS", false)}}, false,
			[]string{"socket: 2 of the 2 package(s) the command introduces or names have a score (1 from the cache)"}},
		{"many findings", projectlane.SocketReport{Introduced: bad}, false, []string{
			"socket: 7 of the 7 package(s) the command introduces or names have a score (0 from the cache)",
			finding("b5", "WARN (critical supply-chain alert: y)"), finding("b4", "WARN (critical vulnerability alert: x)"), finding("b3", "WARN (high-severity alert: cve)"),
			finding("b0", "WARN (score=1)"), finding("b1", "WARN (score=2)"), "socket finding, for information: 2 more package(s), none of them worse"}},
		{"a limit and a finding", projectlane.SocketReport{Introduced: many, CacheGap: "denied"}, false, []string{
			"socket: 1 of the 13 package(s) the command introduces or names have a score (0 from the cache); 12 have none, which holds nothing back: Socket is rate-limited (" +
				"p00@1.0.0, p01@1.0.0, p02@1.0.0, p03@1.0.0, p04@1.0.0, p05@1.0.0, p06@1.0.0, p07@1.0.0, p08@1.0.0, p09@1.0.0 and 2 more)",
			"socket finding, for information: @s/bad@1.0.0: WARN (score=40) https://socket.dev/npm/package/@s/bad/overview/1.0.0",
			"socket: the Socket cache could not be read (denied), so known malware it may name in the rest of the graph was not looked up"}},
	} {
		if got := r.socketLines(&decision{late: c.late, report: projectlane.Report{Socket: &c.socket}}); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n%s", c.what, strings.Join(got, "\n"))
		}
	}
}

// --- where a command goes ----------------------------------------------------------

func TestOnlyAnEstablishedShapeLeavesTheLane(t *testing.T) {
	member := "packages/my pkg/package.json"
	for _, c := range []struct {
		what   string
		change func(t *testing.T, r *Run, snapshot string)
		loaded []string
		route  Route
		stake  string
		kind   Kind
	}{
		{"committed and unchanged", func(*testing.T, *Run, string) {}, nil, HandOver, "", ""},
		{"changed since", func(t *testing.T, r *Run, snapshot string) { write(t, snapshot+"/"+member, "{ }") }, nil,
			Refused, member + " differs from the committed one", ProjectShape},
		{"changed in a file the manager loads", func(t *testing.T, r *Run, snapshot string) { write(t, snapshot+"/"+member, "{ }") }, []string{member},
			Refused, member + " differs from the committed one", ""},
		{"gone from the disk", func(t *testing.T, r *Run, snapshot string) {
			os.Remove(snapshot + "/" + member)
			os.Remove(r.Project + "/" + member)
		}, nil, Refused, member + " differs from the committed one", ProjectShape},
		{"not read", func(t *testing.T, r *Run, snapshot string) { os.Remove(snapshot + "/" + member) }, nil,
			Refused, member + " was not among the files read", ProjectShape},
		{"no repository", func(t *testing.T, r *Run, snapshot string) { os.RemoveAll(r.Project + "/.git") }, nil,
			Refused, "not in a git work tree", ProjectShape},
	} {
		r, said := newRun(t, tool{})
		write(t, r.Project+"/"+member, "{}")
		git(t, r.Project, "init", "-q")
		git(t, r.Project, "add", "-A")
		git(t, r.Project, "commit", "-qm", "base")
		snapshot := r.Scratch + "/snapshot"
		write(t, snapshot+"/"+member, "{}")
		c.change(t, r, snapshot)
		if stop := r.Decide(snapshot, c.loaded...); stop != nil {
			t.Fatalf("%s: a decision with no cause: %+v", c.what, stop)
		}
		r.Collect("a git dependency", member)
		r.Collect("a git dependency", member)
		stop := r.Decide(snapshot, c.loaded...)
		if stop == nil || stop.Route != c.route || !strings.Contains(stop.Stake, c.stake) || stop.Kind != c.kind {
			t.Errorf("%s: %+v", c.what, stop)
		}
		if handed := strings.Contains(said(), "safe: project lane: tool install [lane: one-shot, a git dependency] — the closure is not judged on this route"); handed != (c.route == HandOver) {
			t.Errorf("%s: said %q", c.what, said())
		}
	}
}

// The shape a refusal names may come from a directory above the project, and is
// looked for in what is on the disk.
func TestARefusalAboutAnEstablishedProjectLeavesTheLane(t *testing.T) {
	for _, c := range []struct {
		what    string
		change  func(t *testing.T, r *Run)
		startup bool
		handed  bool
	}{
		{"committed and unchanged", func(*testing.T, *Run) {}, false, true},
		{"the manifest changed", func(t *testing.T, r *Run) { write(t, r.Project+"/package.json", "{ }") }, false, false},
		{"the lockfile is new", func(t *testing.T, r *Run) { write(t, r.Project+"/package-lock.json", "{}") }, false, false},
		{"the file it comes from changed", func(t *testing.T, r *Run) { write(t, r.Project+"/shape", "y") }, false, false},
		{"the manifest above changed", func(t *testing.T, r *Run) { write(t, filepath.Dir(r.Project)+"/package.json", "{ }") }, false, false},
		{"a start-up input", func(*testing.T, *Run) {}, true, false},
		{"after the first question to a service", func(_ *testing.T, r *Run) { r.judging = true }, false, false},
	} {
		r, said := newRun(t, tool{startup: c.startup})
		above := filepath.Dir(r.Project) + "/above"
		r.Project = above + "/project"
		write(t, above+"/package.json", "{}")
		write(t, r.Project+"/package.json", "{}")
		write(t, r.Project+"/shape", "x")
		git(t, above, "init", "-q")
		git(t, above, "add", "-A")
		git(t, above, "commit", "-qm", "base")
		c.change(t, r)
		refusal := Refuse(100, "a shape", "do y")
		stop := r.Standing(refusal, []string{"shape"}, above)
		if handed := stop.Route == HandOver; handed != c.handed || !handed && stop != refusal {
			t.Errorf("%s: %+v", c.what, stop)
		}
		if line := "safe: project lane: tool install [lane: one-shot, a shape] — the closure is not judged on this route"; strings.Contains(said(), line) != c.handed {
			t.Errorf("%s: said %q", c.what, said())
		}
	}
}

// What the machine or the project's directory has, the lane cannot follow: an
// established project keeps the ordinary gate, any other one is refused.
func TestWhatIsOutOfReachLeavesAnEstablishedProjectTheOrdinaryGate(t *testing.T) {
	for _, c := range []struct {
		what   string
		change func(project string)
		files  []string
		route  Route
		stake  string
	}{
		{"committed", func(string) {}, nil, HandOver, ""},
		{"a lockfile that is gone", func(project string) { os.Remove(project + "/package-lock.json") }, nil, Refused, "package-lock.json differs"},
		{"a changed manifest", func(project string) { write(t, project+"/package.json", "{ }") }, nil, Refused, "package.json differs from the committed one"},
		{"a file of the project that is not committed", func(project string) { write(t, project+"/bin/tool", "x") }, []string{"bin/tool"}, Refused, "bin/tool is not committed"},
	} {
		r, said := newRun(t, tool{})
		write(t, r.Project+"/package.json", "{}")
		write(t, r.Project+"/package-lock.json", "{}")
		git(t, r.Project, "init", "-q")
		git(t, r.Project, "add", "-A")
		git(t, r.Project, "commit", "-qm", "base")
		c.change(r.Project)
		stop := r.OutOfReach("a tool that is a wrapper", c.files...)
		if stop.Route != c.route || !strings.Contains(stop.Stake, c.stake) || c.route == Refused && stop.Kind != ManagerCapability {
			t.Errorf("%s: %+v", c.what, stop)
		}
		if handed := strings.Contains(said(), "one-shot, a tool that is a wrapper"); handed != (c.route == HandOver) {
			t.Errorf("%s: said %q", c.what, said())
		}
	}
}

func TestARefusalEndsOnOneLineAndOnlySomeCanBeAnswered(t *testing.T) {
	const hint = "at their terminal the operator can confirm running this one command on the one-shot route"
	for _, c := range []struct {
		what    string
		stop    *Stop
		startup bool
		routing bool
		hint    bool
	}{
		{"a command form", Refuse(100, "x", "do y").As(CommandForm), false, true, true},
		{"no kind", Refuse(100, "x", "do y"), false, true, false},
		{"a start-up input", Refuse(100, "x", "do y").As(CommandForm), true, true, false},
		{"after the first question to a service", Refuse(100, "x", "do y").As(CommandForm), false, false, false},
	} {
		r, said := newRun(t, tool{startup: c.startup})
		r.judging = !c.routing
		if got := r.conclude(c.stop); got.Code != 100 || got.Route != Refused {
			t.Errorf("%s: %+v", c.what, got)
		}
		text := said()
		if !strings.HasPrefix(text, "safe: BLOCKED tool install [lane: project] — x; do y") || strings.Count(text, "\n") != 1 || strings.Contains(text, hint) != c.hint {
			t.Errorf("%s: %q", c.what, text)
		}
	}
	if got := Broken("it failed (exit 3)", ""); got.Stake != "it failed (exit 3; audit-infrastructure breakage, not a package finding)" {
		t.Errorf("two parentheses: %q", got.Stake)
	}
}

// --- the publication ------------------------------------------------------------------

func TestASuccessMustShowWhatItClaims(t *testing.T) {
	request := projectlane.BindRequest{Publish: []projectlane.File{{Rel: "package-lock.json"}, {Rel: "package.json"}}}
	good := func() projectlane.BindReport {
		return projectlane.BindReport{Outcome: "published", Verification: &projectlane.TreeReport{Ok: true},
			Publication: projectlane.PublicationReport{State: "committed", Published: []string{"package.json", "package-lock.json"}}}
	}
	if !publishedWhole(request, good(), false) {
		t.Fatal("a whole report does not count")
	}
	files := good()
	files.Verification = nil
	if !publishedWhole(request, files, true) || publishedWhole(request, good(), true) {
		t.Error("a publication of the files alone shows no tree")
	}
	for what, change := range map[string]func(*projectlane.BindReport){
		"a status":        func(r *projectlane.BindReport) { r.Exit = 32 },
		"no verification": func(r *projectlane.BindReport) { r.Verification = nil },
		"a problem": func(r *projectlane.BindReport) {
			r.Verification.Problems = append(r.Verification.Problems, projectlane.TreeProblem{})
		},
		"not committed":   func(r *projectlane.BindReport) { r.Publication.State = "not_started" },
		"something kept":  func(r *projectlane.BindReport) { r.Publication.Retained = []projectlane.RetainedObject{{Name: "x"}} },
		"one file":        func(r *projectlane.BindReport) { r.Publication.Published = []string{"package.json"} },
		"a changed input": func(r *projectlane.BindReport) { r.Changed = []projectlane.InputChange{{Path: "x"}} },
	} {
		report := good()
		change(&report)
		if publishedWhole(request, report, false) {
			t.Errorf("%s: it counts as published", what)
		}
	}
}

func TestAClearDecisionLeavesNothingAtStake(t *testing.T) {
	good := func() projectlane.Report {
		report := projectlane.Report{Baseline: projectlane.BaselineStatus{Source: "graph"}, Bindability: projectlane.Bindability{Bound: true},
			Cooldown: &projectlane.CooldownReport{}, Socket: &projectlane.SocketReport{}, Bundles: &projectlane.BundleReport{},
			Outcome: projectlane.Outcome{Status: "clear"}}
		for _, class := range []string{"adverse_advisory", "blocking_advisory", "malice", "missing_evidence", "wait"} {
			report.Classes = append(report.Classes, projectlane.ClassOutcome{Class: class})
		}
		return report
	}
	if err := whole(good()); err != nil {
		t.Fatal(err)
	}
	confirmed := good()
	confirmed.GapConfirmed, confirmed.Coverage = true, []projectlane.CoverageGap{{}}
	if err := whole(confirmed); err != nil {
		t.Errorf("a gap the operator accepted: %v", err)
	}
	for what, change := range map[string]func(*projectlane.Report){
		"a status":          func(r *projectlane.Report) { r.Outcome.Exit = 100 },
		"another exit":      func(r *projectlane.Report) { r.Outcome = projectlane.Outcome{Status: "stopped", Exit: 1} },
		"a gap":             func(r *projectlane.Report) { r.Coverage = []projectlane.CoverageGap{{}} },
		"no classes":        func(r *projectlane.Report) { r.Classes = nil },
		"a class left":      func(r *projectlane.Report) { r.Classes[0].Outstanding = 1 },
		"no cooldown":       func(r *projectlane.Report) { r.Cooldown = nil },
		"no bundles":        func(r *projectlane.Report) { r.Bundles = nil },
		"no Socket":         func(r *projectlane.Report) { r.Socket = nil },
		"a time not read":   func(r *projectlane.Report) { r.Cooldown.Skipped = 1 },
		"a bundle not read": func(r *projectlane.Report) { r.Bundles.Skipped = 1 },
		"a refused bundle":  func(r *projectlane.Report) { r.Bundles.Refused = 1 },
		"malice":            func(r *projectlane.Report) { r.Malice = []projectlane.MaliceItem{{}} },
		"a wait":            func(r *projectlane.Report) { r.Cooldown.Waits = []projectlane.CooldownWait{{}} },
		"an unbound graph":  func(r *projectlane.Report) { r.Bindability.Bound = false },
		"a lost baseline":   func(r *projectlane.Report) { r.Baseline.Source = "unreadable" },
		"a finding uncleared": func(r *projectlane.Report) {
			r.Advisories.Introduced = []projectlane.IntroducedAdvice{{Class: "adverse"}}
		},
	} {
		report := good()
		change(&report)
		if whole(report) == nil {
			t.Errorf("%s: the report counts as clear", what)
		}
	}
}

func TestTheInstallsStatusIsTheCommands(t *testing.T) {
	seven, big := 7, 300
	for _, c := range []struct {
		install projectlane.InstallReport
		status  int
		how     string
	}{
		{projectlane.InstallReport{ExitCode: &seven}, 7, "npm exit 7"},
		{projectlane.InstallReport{ExitCode: &big}, 1, "npm failed"},
		{projectlane.InstallReport{Signal: syscall.SIGTERM.String()}, 143, "npm killed by a signal (terminated)"},
		{projectlane.InstallReport{}, 1, "npm failed"},
	} {
		if status, how := installStatus(c.install, "npm"); status != c.status || how != c.how {
			t.Errorf("%+v: %d %q", c.install, status, how)
		}
	}
}

func TestAReportThatIsNotStoredIsOneLine(t *testing.T) {
	for _, c := range []struct {
		result string
		err    error
		line   string
	}{
		{"", nil, ""},
		{projectlane.ReportTooLarge, nil, "the report was not written: it is past its size bound"},
		{projectlane.ReportPruneFailed, nil, "older reports of this project could not be removed"},
		{"", errors.New("x"), "the report could not be written in safe's data directory"},
	} {
		if got := stored(c.result, c.err); (got == "") != (c.line == "") || !strings.Contains(got, c.line) {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

// --- the scripts that did not run --------------------------------------------------------

func TestAScriptLineHoldsOnlyPlainNames(t *testing.T) {
	r, _ := newRun(t, tool{})
	good := projectlane.ScriptPackage{Path: "node_modules/@a/b", RebuildPath: "node_modules/@a/b", Name: "@a/b", Version: "1.0.0", Host: "c@1.0.0"}
	if err := r.printable(projectlane.ScriptsReport{Packages: []projectlane.ScriptPackage{good}, MemberRoots: []projectlane.MemberRootScripts{{Rel: "packages/a", Name: "a"}}}); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*projectlane.ScriptPackage){
		"a command in a name":    func(p *projectlane.ScriptPackage) { p.Name = "a;rm" },
		"a line in a name":       func(p *projectlane.ScriptPackage) { p.Name = "a\nsafe: ok" },
		"a path out of the tree": func(p *projectlane.ScriptPackage) { p.RebuildPath = "node_modules/../x" },
		"an absolute path":       func(p *projectlane.ScriptPackage) { p.Path = "/node_modules/a" },
		"a path in no workspace": func(p *projectlane.ScriptPackage) { p.RebuildPath = "../x/node_modules/a" },
		"a bundle in a command":  func(p *projectlane.ScriptPackage) { p.Host = "$(x)@1.0.0" },
	} {
		bad := good
		change(&bad)
		if r.printable(projectlane.ScriptsReport{Unread: []projectlane.ScriptPackage{bad}}) == nil {
			t.Errorf("%s: it would be printed", what)
		}
	}
	if r.printable(projectlane.ScriptsReport{MemberRoots: []projectlane.MemberRootScripts{{Rel: "-x", Name: "a"}}}) == nil {
		t.Error("a workspace that reads as an option would be printed")
	}
}

func TestThePreviousTreesRecordIsReadOnceAndNeverThroughALink(t *testing.T) {
	r, _ := newRun(t, tool{})
	record := r.Project + "/node_modules/.record"
	if got := r.readPreviousTree(); got != nil {
		t.Errorf("no record: %+v", got)
	}
	write(t, record, "{}")
	if got := r.readPreviousTree(); got == nil || got.unreadable || string(got.raw) != "{}" {
		t.Errorf("a record: %+v", got)
	}
	r.Plan.Frozen = true
	if got := r.readPreviousTree(); got != nil {
		t.Errorf("a frozen install builds a new tree: %+v", got)
	}
	r.Plan.Frozen = false
	unreadable := func(what string) {
		t.Helper()
		done := make(chan *previousTree, 1)
		go func() { done <- r.readPreviousTree() }()
		select {
		case got := <-done:
			if got == nil || !got.unreadable {
				t.Errorf("%s: %+v", what, got)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the reading waits", what)
		}
	}
	os.Remove(record)
	if err := syscall.Mkfifo(record, 0o600); err != nil {
		t.Fatal(err)
	}
	unreadable("a pipe")
	os.Remove(record)
	write(t, record, "{}")
	os.Truncate(record, maxTreeRecord+1)
	unreadable("a record above the limit")
	os.Remove(record)
	os.Symlink(os.DevNull, record)
	unreadable("a link")
	os.RemoveAll(r.Project + "/node_modules")
	write(t, r.Scratch+"/elsewhere/.record", "{}")
	os.Symlink(r.Scratch+"/elsewhere", r.Project+"/node_modules")
	unreadable("a linked tree")
}

// --- files ------------------------------------------------------------------------------

func TestTheStorageIsPrivateAndNeverALink(t *testing.T) {
	root := t.TempDir()
	s := Storage{root + "/data"}
	if err := s.Check("npm-cache"); err != nil {
		t.Errorf("a storage that can be made: %v", err)
	}
	if Exists(s.Root) {
		t.Error("the check wrote something")
	}
	if err := s.Prepare("npm-cache"); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(s.Dir("npm-cache")); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", info, err)
	}
	os.Remove(s.Dir("npm-cache"))
	os.Symlink(root, s.Dir("npm-cache"))
	if s.Prepare("npm-cache") == nil || s.Check("npm-cache") == nil {
		t.Error("a link in the storage is followed")
	}
	os.Symlink(s.Root, root+"/link")
	if (Storage{root + "/link"}).Prepare() == nil {
		t.Error("a storage that is a link is followed")
	}
}

func TestInsideFollowsLinksAndNamesThatDoNotExistYet(t *testing.T) {
	root := t.TempDir()
	os.Mkdir(root+"/project", 0o700)
	os.Symlink(root+"/project", root+"/link")
	os.Symlink(root+"/project/new", root+"/dangling")
	for path, want := range map[string]bool{
		root + "/project":     true,
		root + "/link/x/y":    true,
		root + "/dangling/z":  true,
		root + "/project-two": false,
		root:                  false,
		"relative":            true,
	} {
		if Inside(path, root+"/project") != want {
			t.Errorf("Inside(%s) is %v", path, !want)
		}
	}
}

func TestAnInputIsARegularFile(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/file", "x")
	os.Symlink(dir+"/file", dir+"/link")
	syscall.Mkfifo(dir+"/pipe", 0o600)
	if raw, err := ReadFile(dir + "/file"); err != nil || string(raw) != "x" {
		t.Errorf("%q %v", raw, err)
	}
	for _, name := range []string{"link", "pipe", "", "none"} {
		if _, err := ReadFile(dir + "/" + name); err == nil {
			t.Errorf("%q was read", name)
		}
	}
}

// --- git ----------------------------------------------------------------------------------

func TestTheCommittedFileComesFromTheProjectsOwnRepository(t *testing.T) {
	r, _ := newRun(t, tool{})
	dir := r.Project
	if got, err := ReadCommitted(r.Gate.Host, dir, "a"); err != nil || got.Repository {
		t.Errorf("no repository: %+v %v", got, err)
	}
	git(t, dir, "init", "-q")
	if got, err := ReadCommitted(r.Gate.Host, dir, "a"); err != nil || got.Found || !got.Repository {
		t.Errorf("no commit yet: %+v %v", got, err)
	}
	write(t, dir+"/a", "one")
	write(t, dir+"/sub/a", "two")
	os.Symlink("a", dir+"/link")
	os.Symlink("sub", dir+"/linked")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-qm", "base")
	write(t, dir+"/a", "changed")
	for _, c := range []struct {
		dir, name, raw string
		found, fails   bool
	}{
		{dir, "a", "one", true, false},
		{dir + "/sub", "a", "two", true, false},
		{dir, "sub/a", "two", true, false},
		{dir, "none", "", false, false},
		{dir, "none/a", "", false, false},
		{dir, "link", "", false, true},
		{dir, "sub", "", false, true},
		{dir, "linked/a", "", false, true},
	} {
		got, err := ReadCommitted(r.Gate.Host, c.dir, c.name)
		if (err != nil) != c.fails || got.Found != c.found && !c.fails || !c.fails && string(got.Raw) != c.raw {
			t.Errorf("%s in %s: %+v %v", c.name, c.dir, got, err)
		}
	}
	for name, want := range map[string]string{"link": "a", "linked": "sub", "a": "", "none": "", "sub": ""} {
		if to, found := CommittedLink(r.Gate.Host, dir, name); to != want || found != (want != "") {
			t.Errorf("the committed link %s leads to %q (%v)", name, to, found)
		}
	}
	if err := os.Rename(dir+"/.git/objects", dir+"/.git/gone"); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCommitted(r.Gate.Host, dir, "a"); err == nil {
		t.Error("a damaged repository reads as one without the file")
	}
}

// --- children and signals -------------------------------------------------------------------

func TestWhatACommandStartedEndsWithIt(t *testing.T) {
	dir := t.TempDir()
	// The grandchild leaves the group and keeps the output open.
	cmd := exec.Command("/bin/sh", "-c", "setsid /bin/sh -c 'echo $$ > "+dir+"/pid; exec sleep 60' & sleep 60")
	began := time.Now()
	if code := runLimited(cmd, 700*time.Millisecond, nil); code != gate.TimedOut {
		t.Errorf("status %d", code)
	}
	if time.Since(began) > 10*time.Second {
		t.Errorf("it took %s", time.Since(began))
	}
	raw, err := os.ReadFile(dir + "/pid")
	if err != nil {
		t.Fatal(err)
	}
	// It is killed when runLimited returns; the kernel may still be ending it.
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		stat, err := os.ReadFile("/proc/" + strings.TrimSpace(string(raw)) + "/stat")
		if err != nil || strings.Contains(string(stat), ") Z ") {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("a process outlived the command: %s", stat)
		}
	}
}

func TestASignalEndsTheLaneWhereItStands(t *testing.T) {
	r, _ := newRun(t, tool{})
	r.cancel(interrupted{syscall.SIGTERM})
	reached := false
	stop, ended := r.guard(func() *Stop {
		r.checkpoint()
		reached = true
		return nil
	})
	if reached || stop != nil || ended != syscall.SIGTERM {
		t.Errorf("%v %v %v", reached, stop, ended)
	}
	r.deferred = true
	if _, ended := r.guard(func() *Stop { r.checkpoint(); reached = true; return nil }); !reached || ended != 0 {
		t.Error("a deferred signal ended the lane")
	}
}

// --- settings ----------------------------------------------------------------------------------

func TestTheCooldownIsAWholeNumberOfDays(t *testing.T) {
	days := func(value string) (int, error) {
		policy, err := Cooldown([]byte(`{"install":{"cooldown_days":` + value + `,"cooldown_security_fix":"enforce"}}`))
		if policy.SecurityFix != projectlane.SecurityFixEnforce {
			t.Errorf("%s: the other setting is %q", value, policy.SecurityFix)
		}
		return policy.CooldownDays, err
	}
	for value, want := range map[string]int{"4000": 4000, "36500": 36500, "0": 0, `"007"`: 7, `"` + strings.Repeat("0", 40) + `42"`: 42, "4e3": 4000, "36500.0": 36500,
		"36500.5": 3, "-3": 3, "3.5": 3, `"soon"`: 3, "true": 3, "null": 3, `""`: 3} {
		if got, err := days(value); err != nil || got != want {
			t.Errorf("%s: %d %v", value, got, err)
		}
	}
	for _, value := range []string{"36501", "99999999999999999999", `"99999"`, `"99999999999999999999"`, "4e4", "1e50"} {
		_, err := days(value)
		var refused *ErrCooldown
		if !errors.As(err, &refused) || refused.Value != strings.Trim(value, `"`) && refused.Value != value {
			t.Errorf("%s: %v", value, err)
		}
	}
}

func TestTheEvidenceWindowIsOnlyShortened(t *testing.T) {
	var got []int
	for _, value := range []string{"2", "0", "900", "9000", "-1", "1.5", `"5"`} {
		got = append(got, evidenceWindow([]byte(`{"install":{"lane_evidence_window_seconds":`+value+`}}`)))
	}
	if want := []int{2, 0, 900, 900, 900, 900, 900}; !reflect.DeepEqual(got, want) {
		t.Errorf("%v", got)
	}
}

// --- another manager than npm ---------------------------------------------------------

// php is a manager whose reader supplies the graph.
type php struct{ tool }

func (php) Ecosystem() string { return "composer" }
func (php) TreeDir() string   { return "vendor" }
func (php) Graph(_ *Run, _ string, hosts projectlane.Hosts) (projectlane.Graph, error) {
	return projectlane.NewGraph("composer", []projectlane.Artifact{{Name: "a/b", Version: "v1.0", Source: "https://example.test/a", Registry: "repo.packagist.org",
		Hash: "git:" + strings.Repeat("a", 40), Path: "vendor/a/b", NamedBy: []string{""}}}, hosts)
}

func TestTheAuditorIsToldTheEcosystem(t *testing.T) {
	for _, c := range []struct {
		manager        Manager
		batch, request string
	}{
		{tool{}, "scanner-batch --evidence --state-dir ", `{"candidates":[]}`},
		{php{}, "scanner-batch --ecosystem composer --evidence --state-dir ", `{"candidates":[],"ecosystem":"composer"}`},
	} {
		r, _ := newRun(t, c.manager)
		log := r.Scratch + "/log"
		write(t, r.Gate.Host.Dir+"/safe-audit", "#!/bin/sh\n{ echo \"$*\"; cat; echo; } >> '"+log+"'\n")
		if err := os.Chmod(r.Gate.Host.Dir+"/safe-audit", 0o700); err != nil {
			t.Fatal(err)
		}
		r.readAdvisories(&decision{})
		r.storeCall("lane-acceptances", map[string]any{"candidates": []string{}})
		raw, err := os.ReadFile(log)
		if err != nil || !strings.HasPrefix(string(raw), c.batch) || !strings.Contains(string(raw), "lane-acceptances\n"+c.request+"\n") {
			t.Errorf("%s: %v\n%s", c.manager.Ecosystem(), err, raw)
		}
	}
}

func TestASuppliedGraphIsReadLikeNpms(t *testing.T) {
	r, _ := newRun(t, php{})
	r.Plan.Roots = []projectlane.NamedRoot{{Name: "a/b", Version: "v1.0"}}
	d := &decision{}
	if stop := r.compare(d); stop != nil {
		t.Fatalf("%+v", stop)
	}
	if len(d.asked) != 1 || len(d.candidates) != 1 || d.candidates[0].Host != "repo.packagist.org" || len(d.difference.Introduced) != 1 {
		t.Errorf("%+v", d)
	}
	if tied, untied := Tie(d.target, r.Plan.Roots, nil); len(tied) != 1 || len(untied) != 0 {
		t.Errorf("tied %v, untied %v", tied, untied)
	}
	report := projectlane.BindReport{Verification: &projectlane.TreeReport{Present: []projectlane.TreePresent{{Name: "a/b", Version: "v1.0", Path: "vendor/a/b"}}}}
	if !present(d.target, report, nil, "a/b", "v1.0") || present(d.target, report, nil, "a/b", "v2.0") {
		t.Error("the installed tree is not read by the same rule")
	}
	if r.key("a/b") != "php:a/b" {
		t.Errorf("the auditor's store has no key %q", r.key("a/b"))
	}
}

func TestTheReportNamesWhatWasRepairedAndWhatStays(t *testing.T) {
	got := advisoryNames(projectlane.AdvisoryReport{
		Fixed:          []projectlane.FixedAdvisory{{Name: "a/b", ID: "CVE-1", Severity: "critical", Versions: []string{"1.0"}}, {Name: "a/b", ID: "CVE-2", Severity: "low", Versions: []string{"1.0"}}},
		AlreadyPresent: []projectlane.PresentAdvisory{{Name: "c/d", ID: "CVE-3", Severity: "high", VersionsAfter: []string{"2.0", "3.0"}}},
	})
	if want := []string{"fixed: a/b@1.0 CVE-1 (critical)", "still there: c/d@2.0, 3.0 CVE-3 (high)"}; !slices.Equal(got, want) {
		t.Errorf("said %q", got)
	}
}

func TestACommandThatAnotherProgramStarts(t *testing.T) {
	r, _ := newRun(t, tool{})
	r.Verb, r.Gate.Via = "install", "corepack"
	if stop := r.StartedElsewhere(); !strings.HasPrefix(stop.Stake, "corepack tool install is not covered by the project lane: corepack would") || stop.Code != host.Policy {
		t.Errorf("%+v", stop)
	}
}

func TestVerificationFailureNamesItsCauseWithoutEmptyParens(t *testing.T) {
	r, _ := newRun(t, php{})
	// When tree verification errors before producing a TreeReport, Detail holds the reason.
	stop := r.bindOutcome(projectlane.BindRequest{}, projectlane.BindReport{
		Outcome: "verification_failed",
		Detail:  "the staged tree could not be verified: Composer installed no vendor directory",
	})
	if strings.Contains(stop.Stake, "()") || !strings.Contains(stop.Stake, "Composer installed no vendor directory") {
		t.Errorf("with detail: %q", stop.Stake)
	}
	// When neither Problems nor Detail is present, no empty parentheses are printed.
	stop = r.bindOutcome(projectlane.BindRequest{}, projectlane.BindReport{Outcome: "verification_failed"})
	if strings.Contains(stop.Stake, "()") {
		t.Errorf("without detail: %q", stop.Stake)
	}
}
