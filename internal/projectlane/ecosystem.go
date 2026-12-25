package projectlane

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
)

// Ecosystem is what the core must know about the packages of one registry
// world: the grammar of an identity, the public registry, and whether a source
// can be held to a name without asking anybody.
type Ecosystem struct {
	// Name is the ecosystem's name in the private-registry stores and in the
	// requests to the auditor, and Receipts its name in the auditor's stores.
	Name, Receipts string
	// Registry is the host of the public registry. Public advisories speak for
	// its artifacts, and standing acceptances name it.
	Registry string

	name, version, hash func(string) bool
	// archive accepts what other managers of the ecosystem keep in place of the
	// registry's hash. Only a graph that such a manager supplied can have one: in
	// npm's own lockfile it is no hash.
	archive func(string) bool
	// canonical holds a source to a name and a version on one of the hosts.
	// Without it the manager that read the lockfile says which registry an
	// artifact comes from (Artifact.Registry), and what is wrong with it.
	canonical func(source, name, version string, hosts map[string]struct{}) bool
	// under reports whether a source lies below a registered private origin,
	// for an ecosystem whose addresses are not simply paths of the origin.
	under func(source, origin string) bool
	// home is a source as a person knows it, empty for one it cannot name.
	home func(source string) string
	// verbs and events are the commands and the script events of the
	// ecosystem's managers, for the report document.
	verbs, events map[string]bool
	// extra holds the commands that no list can have: the programs that
	// extend the manager.
	extra *regexp.Regexp
}

const npm = "npm"

// ecosystems are the ones the lane judges. Another one is a row here.
var ecosystems = map[string]Ecosystem{
	npm: {Name: npm, Receipts: npm, Registry: DefaultRegistryHost, name: validPackageName, version: validVersion, hash: validIntegrity,
		archive: validYarnChecksum, canonical: canonicalTarball, verbs: reportVerbs, events: scriptEvents},
	"composer": {Name: "composer", Receipts: "php", Registry: "repo.packagist.org", name: validComposerName, version: validComposerVersion, hash: validComposerHash,
		under: privtrust.UnderComposerOrigin, home: privtrust.ComposerHome,
		verbs:  setOf("install", "update", "require", "remove", "reinstall", "bump"),
		events: setOf("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump", "post-root-package-install", "post-create-project-cmd")},
	"python": {Name: "python", Receipts: "python", Registry: "pypi.org", name: validPythonName, version: validPythonVersion, hash: validPythonHash,
		verbs: setOf("sync", "add", "remove", "lock", "run")},
	"go": {Name: "go", Receipts: "go", Registry: "proxy.golang.org", name: validModulePath, version: validModuleVersion, hash: validModuleHash,
		verbs: setOf("get", "build", "test", "vet", "run", "install", "tool", "mod download", "mod tidy", "mod vendor")},
	"cargo": {Name: "cargo", Receipts: "rust", Registry: "index.crates.io", name: validCrateName, version: validVersion, hash: validCrateHash,
		verbs: setOf("add", "update", "remove", "fetch", "build", "check", "test", "run", "clippy", "bench", "doc", "rustc", "rustdoc", "fix", "vendor", "generate-lockfile",
			"package", "publish", "install"),
		extra: regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z`)},
}

// yarnChecksum is what a yarn.lock holds an archive to: the digest of the
// archive Yarn made. A package of one platform can have none, and says so.
var yarnChecksum = regexp.MustCompile(`\A(?:[0-9a-f]{128}|unchecked)\z`)

func validYarnChecksum(hash string) bool { return yarnChecksum.MatchString(hash) }

// validHash holds what ties an artifact to its bytes to the grammar of the
// manager that wrote it.
func (g Graph) validHash(hash string) bool {
	eco := g.ecosystem()
	return eco.hash(hash) || g.supplied && eco.archive != nil && eco.archive(hash)
}

func setOf(words ...string) map[string]bool {
	set := make(map[string]bool, len(words))
	for _, word := range words {
		set[word] = true
	}
	return set
}

// EcosystemOf is the ecosystem of a name, npm's for the empty one: the
// documents that are about npm do not say so.
func EcosystemOf(name string) (Ecosystem, bool) {
	if name == "" {
		name = npm
	}
	eco, ok := ecosystems[name]
	return eco, ok
}

func (e Ecosystem) validVerb(verb string) bool {
	return e.verbs[verb] || e.extra != nil && e.extra.MatchString(verb)
}

func (e Ecosystem) underOrigin(source, origin string) bool {
	if e.under != nil {
		return e.under(source, origin)
	}
	return privateTarball(source, origin)
}

func (e Ecosystem) underAny(source string, origins []string) bool {
	return slices.ContainsFunc(origins, func(origin string) bool { return e.underOrigin(source, origin) })
}

// ValidName and ValidVersion hold an identity to the ecosystem's grammar. What
// passes can stand in a path, a message and a command.
func (e Ecosystem) ValidName(name string) bool       { return e.name != nil && e.name(name) }
func (e Ecosystem) ValidVersion(version string) bool { return e.version != nil && e.version(version) }

// tag is the ecosystem's name in a document: nothing for npm.
func (e Ecosystem) tag() string {
	if e.Name == npm {
		return ""
	}
	return e.Name
}

func (g Graph) ecosystem() Ecosystem {
	eco, _ := EcosystemOf(g.Ecosystem)
	return eco
}

// Composer's identities. A name is vendor/project in lower case. A version is
// what a tag of the project says, with or without a "v" and of two to four
// numbers, or the name of a branch (dev-main, 1.x-dev), which is no release:
// its commit says what is installed.
var (
	composerName    = regexp.MustCompile(`\A[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:(?:[_.]|-{1,2})?[a-z0-9]+)*\z`)
	composerVersion = regexp.MustCompile(`\A[vV]?[0-9]+(?:\.[0-9]+){0,3}(?:[._-]?(?:stable|beta|b|RC|rc|alpha|a|patch|pl|p)(?:[.-]?[0-9]+)*)?(?:\+[0-9A-Za-z.-]+)?\z`)
	composerBranch  = regexp.MustCompile(`\A(?:dev-[A-Za-z0-9._/#+-]+|[vV]?[0-9]+(?:\.(?:[0-9]+|[xX*]))*-dev)\z`)
	composerHash    = regexp.MustCompile(`\A(?:git:[0-9a-f]{40}|sha1:[0-9a-f]{40}|ref:[0-9a-f]{64})\z`)
)

func validComposerName(name string) bool { return len(name) <= 214 && composerName.MatchString(name) }
func validComposerVersion(version string) bool {
	return len(version) <= 128 && (composerVersion.MatchString(version) || ComposerBranch(version))
}

// ComposerBranch reports whether a version of a composer.lock is a branch.
func ComposerBranch(version string) bool { return composerBranch.MatchString(version) }

// validComposerHash accepts what stands for a hash in a composer.lock: the
// commit an archive is made from, the digest of an archive, or, where the
// repository gives neither, the digest of what the lockfile says of it.
func validComposerHash(hash string) bool { return composerHash.MatchString(hash) }

// Python's identities. A name is in its normalized form, and a version in the
// one of PEP 440. A release has several files, so what stands for its hash is
// the digest of their digests.
var (
	pythonName    = regexp.MustCompile(`\A[a-z0-9]+(?:-[a-z0-9]+)*\z`)
	pythonVersion = regexp.MustCompile(`\A(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc)[0-9]+)?(?:\.post[0-9]+)?(?:\.dev[0-9]+)?(?:\+[a-z0-9]+(?:\.[a-z0-9]+)*)?\z`)
	pythonHash    = regexp.MustCompile(`\Afiles-sha256:[0-9a-f]{64}\z`)
)

func validPythonName(name string) bool { return len(name) <= 214 && pythonName.MatchString(name) }
func validPythonVersion(version string) bool {
	return len(version) <= 128 && pythonVersion.MatchString(version)
}
func validPythonHash(hash string) bool { return pythonHash.MatchString(hash) }

// Go's identities. A module path starts with a domain, and a version has its
// "v". The hash is the one of go.sum. A vendored module has none there when
// go.sum does not name it: its place is taken by a word.
var (
	modulePath    = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9-]*(?:\.[A-Za-z0-9-]+)+(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*\z`)
	moduleHash    = regexp.MustCompile(`\A(?:h1:[A-Za-z0-9+/]{43}=|vendored)\z`)
	crateName     = regexp.MustCompile(`\A[A-Za-z][A-Za-z0-9_-]{0,63}\z`)
	crateChecksum = regexp.MustCompile(`\A(?:sha256:[0-9a-f]{64}|git:[0-9a-f]{40}(?:[0-9a-f]{24})?)\z`)
)

func validModulePath(name string) bool { return len(name) <= 214 && modulePath.MatchString(name) }
func validModuleVersion(version string) bool {
	bare, marked := strings.CutPrefix(version, "v")
	return marked && len(version) <= 128 && validVersion(bare)
}
func validModuleHash(hash string) bool { return moduleHash.MatchString(hash) }

// Cargo's identities: a crate's name, a version without a "v", and the
// checksum of its archive or, from a git repository, the commit.
func validCrateName(name string) bool { return crateName.MatchString(name) }
func validCrateHash(hash string) bool { return crateChecksum.MatchString(hash) }

// Artifact is one package of a plan, as the manager that read it states it.
type Artifact struct {
	Name, Version string
	// Alias is the name it is installed under when that is not its own.
	Alias string
	// Source is where the bytes come from, as the lockfile writes it.
	Source string
	// Hash ties the artifact to its bytes: the lockfile's digest or, where the
	// manager keeps none, the immutable reference in its place (a commit). A
	// change of it is another artifact.
	Hash string
	// Registry is the host of the registry the lockfile says the artifact was
	// resolved from, when that is not the host of Source.
	Registry string
	// Kind is one of the Kind constants, KindRegistry when empty.
	Kind string
	// Path is its place in the installed tree, or another key that no other
	// artifact of the plan has.
	Path string
	// NamedBy are the directories whose manifest names the package, "" for the
	// project itself. Nothing names a package that others bring.
	NamedBy []string
	// Needs are the Paths of the artifacts this one depends on. A refusal then
	// says which package of the project brings what was refused. A manager whose
	// lockfile does not say it leaves it empty.
	Needs         []string
	Dev, Optional bool
	// Unattested is one of the Unattested constants for an artifact that no
	// public record speaks for, empty for the others. A registration of its
	// name as private wins over it.
	Unattested string
	// Established: the state the project has committed, or that the lane judged
	// before, already takes this package from this very source.
	Established bool
	// Unbound are the Reason constants for which the manager cannot hold the
	// artifact to its source. The core adds its own.
	Unbound []string
}

// NewGraph is the graph of a plan another reader than LoadGraph read. Private
// names and public evidence follow the rules LoadGraph applies.
func NewGraph(ecosystem string, artifacts []Artifact, hosts Hosts) (Graph, error) {
	eco, ok := EcosystemOf(ecosystem)
	if !ok {
		return Graph{}, fmt.Errorf("the lane does not know the ecosystem %q", ecosystem)
	}
	graph := Graph{Ecosystem: eco.tag(), Occurrences: make([]Occurrence, 0, len(artifacts)), supplied: true}
	eligible := eco.publicHosts(hosts)
	for _, a := range artifacts {
		if a.Path == "" || a.Name == "" {
			return Graph{}, fmt.Errorf("an artifact without a name or a place: %q at %q", a.Name, a.Path)
		}
		occ := Occurrence{Path: a.Path, Name: a.Name, Alias: a.Alias, Version: a.Version, Origin: stripCredentials(a.Source), Integrity: a.Hash,
			Kind: a.Kind, Dev: a.Dev, Optional: a.Optional, Host: strings.ToLower(a.Registry), NamedBy: slices.Clone(a.NamedBy),
			namedAt: slices.Clone(a.NamedBy), needs: slices.Clone(a.Needs), Unattested: a.Unattested, Established: a.Unattested != "" && a.Established,
			descriptor: a.Source, refused: slices.Clone(a.Unbound)}
		if occ.Kind == "" {
			occ.Kind = KindRegistry
		}
		if occ.Host == "" {
			occ.Host = hostOf(occ.Origin)
		}
		if hosts.Private != nil {
			annotatePrivate(&occ, hosts.Private, eco.Name, a.Name, a.Alias)
		}
		if occ.PrivateLane != "" && occ.Kind == KindRegistry {
			occ.Unattested, occ.Established = "", false
		}
		if occ.Kind == KindRegistry && occ.PrivateLane == "" && occ.Unattested == "" {
			_, occ.Public = eligible[occ.Host]
		}
		graph.Occurrences = append(graph.Occurrences, occ)
	}
	sort.Slice(graph.Occurrences, func(i, j int) bool { return graph.Occurrences[i].Path < graph.Occurrences[j].Path })
	for i := 1; i < len(graph.Occurrences); i++ {
		if graph.Occurrences[i].Path == graph.Occurrences[i-1].Path {
			return Graph{}, fmt.Errorf("two artifacts at %q", graph.Occurrences[i].Path)
		}
	}
	return graph, nil
}

func (e Ecosystem) publicHosts(hosts Hosts) map[string]struct{} {
	return hostSet(e.Registry, hosts.PublicEvidence)
}

func hostSet(first string, more []string) map[string]struct{} {
	set := map[string]struct{}{first: {}}
	for _, host := range more {
		if host = strings.ToLower(strings.TrimSpace(host)); host != "" {
			set[host] = struct{}{}
		}
	}
	return set
}

// Places are the paths where the package that a directory of the project names
// can be installed, the nearest first: dir is a workspace, "" for the project.
func (g Graph) Places(dir, name string) []string {
	if g.supplied {
		var places []string
		for _, o := range g.Occurrences {
			if o.Name == name && slices.Contains(o.NamedBy, dir) {
				places = append(places, o.Path)
			}
		}
		return places
	}
	hoisted := "node_modules/" + name
	if dir == "" {
		return []string{hoisted}
	}
	return []string{dir + "/" + hoisted, hoisted}
}

// Nearest reports whether the first of the Places that holds a package hides
// the others, as in npm's tree. A plan that another reader made names exactly
// the packages a directory gets: two for one name, when one has an alias.
func (g Graph) Nearest() bool { return !g.supplied }
