package projectlane

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
)

const commit = "git:0123456789abcdef0123456789abcdef01234567"

func monolog() Artifact {
	return Artifact{Name: "monolog/monolog", Version: "3.5.0", Source: "https://api.github.com/repos/Seldaek/monolog/zipball/0123456789abcdef0123456789abcdef01234567",
		Hash: commit, Registry: "repo.packagist.org", Path: "vendor/monolog/monolog", NamedBy: []string{""}}
}

func supplied(t *testing.T, hosts Hosts, artifacts ...Artifact) Graph {
	t.Helper()
	graph, err := NewGraph("composer", artifacts, hosts)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func TestASuppliedArtifactIsHeldToItsOwnEcosystem(t *testing.T) {
	for _, c := range []struct {
		what   string
		change func(*Artifact)
		reason string // "" when it is bound
		public bool
	}{
		{"as the registry gives it", func(*Artifact) {}, "", true},
		{"a tag with a v", func(a *Artifact) { a.Version = "v11.2.0" }, "", true},
		{"a source of no known registry", func(a *Artifact) { a.Registry = "" }, ReasonOriginNotCanonical, false},
		{"npm's registry", func(a *Artifact) { a.Registry = DefaultRegistryHost }, ReasonOriginNotCanonical, false},
		{"npm's grammar of a name", func(a *Artifact) { a.Name = "monolog" }, ReasonIdentityInvalid, true},
		{"a name that leaves the tree", func(a *Artifact) { a.Name = "../monolog" }, ReasonIdentityInvalid, true},
		{"a branch", func(a *Artifact) { a.Version, a.Unattested = "dev-main", UnattestedBranch }, "", false},
		{"a branch by number", func(a *Artifact) { a.Version, a.Unattested = "1.2.x-dev", UnattestedBranch }, "", false},
		{"no version", func(a *Artifact) { a.Version = "main" }, ReasonIdentityInvalid, true},
		{"another repository", func(a *Artifact) { a.Registry, a.Unattested = "", UnattestedSource }, "", false},
		{"another repository without a hash", func(a *Artifact) { a.Registry, a.Unattested, a.Hash = "", UnattestedSource, "" }, ReasonIntegrityMissing, false},
		{"nothing that ties it to its bytes", func(a *Artifact) { a.Hash = "" }, ReasonIntegrityMissing, true},
		{"npm's hash", func(a *Artifact) { a.Hash = "sha1-" + strings.Repeat("A", 27) + "=" }, ReasonIntegrityMalformed, true},
		{"no source", func(a *Artifact) { a.Source = "" }, ReasonOriginMissing, true},
		{"what the manager refuses", func(a *Artifact) { a.Unbound = []string{ReasonOwnShrinkwrap} }, ReasonOwnShrinkwrap, true},
		{"a checkout", func(a *Artifact) { a.Kind = KindGit }, ReasonKindNotAdmitted, false},
	} {
		artifact := monolog()
		c.change(&artifact)
		graph := supplied(t, Hosts{}, artifact)
		verdict := CheckBindable(graph, nil)
		var reasons []string
		for _, unbound := range verdict.Unbound {
			reasons = append(reasons, unbound.Reason)
		}
		if verdict.Bound != (c.reason == "") || c.reason != "" && !slices.Contains(reasons, c.reason) {
			t.Errorf("%s: %v, want %q", c.what, reasons, c.reason)
		}
		if public := len(graph.Identities()) == 1; public != c.public {
			t.Errorf("%s: public %v", c.what, public)
		}
	}
}

func TestASuppliedGraphNeedsOnePlaceForEachArtifact(t *testing.T) {
	nowhere, twice := monolog(), monolog()
	nowhere.Path = ""
	twice.Name = "psr/log"
	for what, artifacts := range map[string][]Artifact{"no place": {nowhere}, "one place for two": {monolog(), twice}} {
		if _, err := NewGraph("composer", artifacts, Hosts{}); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := NewGraph("cpan", nil, Hosts{}); err == nil {
		t.Error("an ecosystem without rules is judged by none")
	}
}

// A graph of another npm manager follows npm's rules, whatever its paths.
func TestASuppliedNpmGraphIsHeldToTheCanonicalTarball(t *testing.T) {
	artifact := Artifact{Name: "@a/b", Version: "1.0.0", Source: "https://registry.npmjs.org/@a/b/-/b-1.0.0.tgz", Hash: "sha1-" + strings.Repeat("A", 27) + "=",
		Path: "node_modules/.pnpm/@a+b@1.0.0/node_modules/@a/b", NamedBy: []string{"packages/x"}}
	for source, bound := range map[string]bool{artifact.Source: true, "https://registry.npmjs.org/c/-/c-1.0.0.tgz": false} {
		artifact.Source = source
		graph, err := NewGraph("npm", []Artifact{artifact}, Hosts{})
		if err != nil {
			t.Fatal(err)
		}
		if graph.Ecosystem != "" || CheckBindable(graph, nil).Bound != bound {
			t.Errorf("%s: ecosystem %q, bound %v", source, graph.Ecosystem, !bound)
		}
	}
}

func TestAPrivateNameOfAnotherEcosystemIsNotThisOnes(t *testing.T) {
	view := privtrust.Build(privtrust.Policy{Registries: map[string]privtrust.Registry{
		"ours": {Ecosystem: "npm", Origin: "https://npm.example.test", Namespace: []string{"@ours"}}}}, privtrust.FollowState{}, nil)
	graph := supplied(t, Hosts{Private: view}, monolog())
	if o := graph.Occurrences[0]; o.PrivateLane != "" || !o.Public {
		t.Errorf("%+v", o)
	}
}

func TestPlacesFollowWhoNamesThePackage(t *testing.T) {
	root, member, brought := monolog(), monolog(), monolog()
	member.Path, member.Version, member.NamedBy = "packages/a/vendor/monolog/monolog", "2.0.0", []string{"packages/a"}
	brought.Path, brought.Version, brought.NamedBy = "vendor/x/monolog", "1.0.0", nil
	graph := supplied(t, Hosts{}, root, member, brought)
	for dir, want := range map[string][]string{"": {root.Path}, "packages/a": {member.Path}, "packages/b": nil} {
		if got := graph.Places(dir, "monolog/monolog"); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v, want %v", dir, got, want)
		}
	}
	if got := (Graph{}).Places("packages/a", "x"); !reflect.DeepEqual(got, []string{"packages/a/node_modules/x", "node_modules/x"}) {
		t.Errorf("npm's: %v", got)
	}
}

// The difference and the advisories work on identities alone, so the case the
// lane exists for holds for every ecosystem: a bump out of a critical advisory
// passes with other advisories still there.
func TestASuppliedGraphIsJudgedByWhatTheCommandIntroduces(t *testing.T) {
	old, kept := monolog(), monolog()
	old.Version, old.Hash = "3.4.0", "git:"+strings.Repeat("a", 40)
	kept.Name, kept.Path = "psr/log", "vendor/psr/log"
	advice := func(name, version, id string) IdentityEvidence {
		e := IdentityEvidence{Name: name, Version: version, Coverage: CoverageComplete}
		if id != "" {
			e.Advisories = []AdvisoryHit{{ID: id, Severity: "critical"}}
		}
		return e
	}
	for what, id := range map[string]string{"the fix": "", "another critical": "GHSA-new"} {
		report := Decide(Input{Baseline: supplied(t, Hosts{}, old, kept), HasBaseline: true, Target: supplied(t, Hosts{}, monolog(), kept),
			Evidence: Evidence{SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}}, Identities: []IdentityEvidence{
				advice("monolog/monolog", "3.4.0", "GHSA-old"), advice("monolog/monolog", "3.5.0", id), advice("psr/log", "3.5.0", "GHSA-kept")}}})
		if clear := report.Outcome.Status == "clear"; clear != (id == "") {
			t.Errorf("%s: %+v", what, report.Outcome)
		}
		if len(report.Advisories.Fixed) != 1 || len(report.Advisories.AlreadyPresent) != 1 {
			t.Errorf("%s: fixed %v, already present %v", what, report.Advisories.Fixed, report.Advisories.AlreadyPresent)
		}
	}
}

func TestTheReportDocumentIsAboutOneEcosystem(t *testing.T) {
	in := baseInputs(strings.NewReplacer(`"name":"a"`, `"name":"a/b"`, `"name":"vuln"`, `"name":"v/uln"`, `"1.0.0"`, `"v1.0"`).Replace(clearReport))
	in.Ecosystem, in.Verb = "composer", "require"
	in.Scripts = []byte(`{"schema_version":3,"source":"tree","previous":"none","total":0,"packages":[],"unread_total":0,"unread":[],"root":{"events":["post-autoload-dump"],"gyp":false}}`)
	doc := mustBuild(t, in)
	if doc.Ecosystem != "composer" || len(doc.Decision.Difference.Added) != 1 || len(doc.Decision.AlreadyPresent) != 1 || doc.Decision.Difference.Introduced[0].Version != "v1.0" ||
		doc.Scripts == nil || doc.Scripts.Root == nil || doc.Scripts.Root.Events[0] != "post-autoload-dump" {
		t.Fatalf("%+v", doc)
	}
	in.Ecosystem = ""
	if _, err := BuildReportDocument(in); err == nil {
		t.Error("npm has no command require")
	}
	raw, _ := json.Marshal(mustBuild(t, baseInputs(clearReport)))
	if strings.Contains(string(raw), "ecosystem") {
		t.Errorf("npm's document changed: %s", raw)
	}
}

func TestAYarnChecksumTiesOnlyWhatYarnSupplied(t *testing.T) {
	sum := strings.Repeat("0a", 64)
	source := "https://registry.npmjs.org/left/-/left-1.0.0.tgz"
	for hash, bound := range map[string]bool{sum: true, "unchecked": true, "10c0/" + sum: false, sum[2:]: false, "": false} {
		graph, err := NewGraph("npm", []Artifact{{Name: "left", Version: "1.0.0", Source: source, Hash: hash, Path: "left@npm:1.0.0"}}, Hosts{})
		if err != nil {
			t.Fatal(err)
		}
		if got := CheckBindable(graph, nil).Bound; got != bound {
			t.Errorf("%q: bound is %v", hash, got)
		}
	}
	lock := `{"lockfileVersion":3,"packages":{"":{},"node_modules/left":{"version":"1.0.0","resolved":"` + source + `","integrity":"unchecked"}}}`
	path := t.TempDir() + "/package-lock.json"
	if err := os.WriteFile(path, []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	graph, err := LoadGraph(path, Hosts{})
	if err != nil {
		t.Fatal(err)
	}
	if CheckBindable(graph, nil).Bound {
		t.Error("npm's lockfile can say that it has no hash")
	}
}

func TestASourceTheOperatorTakesOutOfThePublicRecordIsBoundByItsHash(t *testing.T) {
	for _, c := range []struct {
		what, ecosystem, name, version, hash, kind, reason string
		public                                             bool
	}{
		{"a crate", "cargo", "serde_json", "1.0.0", "sha256:" + strings.Repeat("a", 64), "", "", true},
		{"a crate of a git repository", "cargo", "serde", "1.0.0", commit, KindUnlisted, "", false},
		{"a crate with no hash", "cargo", "serde", "1.0.0", "", KindUnlisted, ReasonIntegrityMissing, false},
		{"a crate with a short hash", "cargo", "serde", "1.0.0", "sha256:ab", "", ReasonIntegrityMalformed, true},
		{"a crate with a path for a name", "cargo", "../serde", "1.0.0", "sha256:" + strings.Repeat("a", 64), "", ReasonIdentityInvalid, true},
		{"a module", "go", "example.test/m", "v1.0.0", "h1:" + strings.Repeat("A", 43) + "=", "", "", true},
		{"a private module", "go", "example.test/m", "v1.0.0", "h1:" + strings.Repeat("A", 43) + "=", KindUnlisted, "", false},
		{"a private module at no version", "go", "example.test/m", "main", "h1:" + strings.Repeat("A", 43) + "=", KindUnlisted, ReasonIdentityInvalid, false},
	} {
		eco, _ := EcosystemOf(c.ecosystem)
		graph, err := NewGraph(c.ecosystem, []Artifact{{Name: c.name, Version: c.version, Hash: c.hash, Kind: c.kind, Registry: eco.Registry, Source: "https://" + eco.Registry + "/x", Path: "x"}}, Hosts{})
		if err != nil {
			t.Fatal(err)
		}
		verdict := CheckBindable(graph, nil)
		if verdict.Bound != (c.reason == "") || c.reason != "" && verdict.Unbound[0].Reason != c.reason {
			t.Errorf("%s: %+v, want %q", c.what, verdict.Unbound, c.reason)
		}
		if public := len(graph.Identities()) == 1; public != c.public {
			t.Errorf("%s: public %v", c.what, public)
		}
	}
}
