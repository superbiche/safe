package treescan

import (
	"path/filepath"
	"strings"
	"testing"
)

// The lockfiles below name the private packages in every place their format
// has for a name: as a package, as a dependency, in a key and in an address.
var privateLockfiles = map[string]string{
	"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{
	  "":{"name":"app","dependencies":{"@acme/core":"1.0.0","left-pad":"1.3.0"}},
	  "node_modules/@acme/core":{"version":"1.0.0","resolved":"https://npm.corp.example/@acme%2fcore/-/core-1.0.0.tgz","dependencies":{"left-pad":"1.3.0"}},
	  "node_modules/left-pad":{"version":"1.3.0","resolved":"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"}}}`,
	"pnpm-lock.yaml": `lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      '@acme/core':
        specifier: 1.0.0
        version: 1.0.0(left-pad@1.3.0)
      left-pad:
        specifier: 1.3.0
        version: 1.3.0

packages:

  '@acme/core@1.0.0':
    resolution: {integrity: sha512-a, tarball: https://npm.corp.example/@acme/core/-/core-1.0.0.tgz}
    peerDependencies:
      left-pad: '*'

  left-pad@1.3.0:
    resolution: {integrity: sha512-b}

snapshots:

  '@acme/core@1.0.0(left-pad@1.3.0)':
    dependencies:
      left-pad: 1.3.0

  left-pad@1.3.0: {}
`,
	"yarn.lock": `# yarn lockfile v1


"@acme/core@^1.0.0":
  version "1.0.0"
  resolved "https://npm.corp.example/@acme/core/-/core-1.0.0.tgz#abc"
  dependencies:
    left-pad "1.3.0"

left-pad@1.3.0:
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#def"
  dependencies:
    "@acme/core" "1.0.0"
`,
	"bun.lock": `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "@acme/core": "1.0.0",
        "left-pad": "1.3.0",
      },
    },
  },
  "packages": {
    "@acme/core": ["@acme/core@1.0.0", "https://npm.corp.example/@acme/core/-/core-1.0.0.tgz", {}, "sha512-a"],

    "left-pad": ["left-pad@1.3.0", "", {}, "sha512-b"],
  }
}
`,
	"uv.lock": `version = 1

[[package]]
name = "acme-core"
version = "1.0.0"
source = { registry = "https://python.corp.example/simple" }
sdist = { url = "https://python.corp.example/acme_core-1.0.0.tar.gz" }

[package.metadata]
requires-dist = [{ name = "left-pad" }]

[[package]]
name = "left-pad"
version = "1.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "acme-core" },
]
`,
	"poetry.lock": `[[package]]
name = "Acme_Core"
version = "1.0.0"

[[package]]
name = "left-pad"
version = "1.3.0"

[package.dependencies]
acme-core = ">=1.0"

[metadata]
lock-version = "2.0"
`,
	"Pipfile.lock": `{"_meta":{"hash":{"sha256":"0"}},"default":{"acme.core":{"version":"==1.0.0"},"left-pad":{"version":"==1.3.0"}},"develop":{"acme-core":{"version":"==1.0.0"}}}`,
	"go.mod": `module git.acme.example/team/app

go 1.25

require (
	git.acme.example/team/core v1.0.0
	left-pad.example/x v1.3.0
)

replace git.acme.example/team/core => ../core
`,
	"composer.lock": `{"content-hash":"abc","packages":[
  {"name":"acme/core","version":"1.0.0","dist":{"url":"https://satis.corp.example/acme/core.zip"},"require":{"left-pad/pkg":"^1.3"}},
  {"name":"left-pad/pkg","version":"1.3.0","require":{"acme/core":"^1.0","acme/other":"^1.0"}}
],"packages-dev":[
  {"name":"acme/dev","version":"0.1.0"}
]}`,
}

func TestAPublicServiceIsNeverGivenAPrivateName(t *testing.T) {
	for name, text := range privateLockfiles {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			lock := write(t, filepath.Join(dir, name), text)
			if name == "package-lock.json" {
				write(t, filepath.Join(dir, "package.json"), `{"name":"app","dependencies":{"@acme/core":"1.0.0","left-pad":"1.3.0"}}`)
			}
			p := filterFor(t, acme)
			file, ok := p.lockfile(lock)
			if !ok || file.path == lock || filepath.Base(file.path) != name {
				t.Fatalf("%+v %v", file, ok)
			}
			public := strings.ToLower(read(t, file.path))
			hasNone(t, name, public, "@acme/", "@acme%2f", "acme-core", "acme_core", "acme.core", "git.acme.example/team", "acme/core", "acme/dev", "acme/other")
			hasAll(t, name, public, "left-pad", "1.3.0")
			if n := p.omitted[lockfileEcosystem(name)]; n == 0 {
				t.Error("the report would not say that something was left out")
			}
			if again, _ := p.lockfile(lock); again != file {
				t.Error("a second scanner makes a second copy")
			}
			if read(t, lock) != text {
				t.Error("the project's file changed")
			}
		})
	}
}

func TestALockfileWithoutPrivateNamesIsGivenAsItIs(t *testing.T) {
	for name, text := range privateLockfiles {
		lock := write(t, filepath.Join(t.TempDir(), name), text)
		other := map[string][]string{"npm": {"@other/*"}, "python": {"other"}, "go": {"other.example/x"}, "composer": {"other/*"}}
		for _, names := range []map[string][]string{nil, other} {
			if file, ok := filterFor(t, names).lockfile(lock); !ok || file.path != lock {
				t.Errorf("%s, %v: %+v %v", name, names, file, ok)
			}
		}
	}
}

func TestAPrivateNameIsAWholeName(t *testing.T) {
	p := filterFor(t, map[string][]string{"npm": {"@acme/core", "@wide/*"}, "python": {"acme-core"}, "go": {"git.acme.example/team"}, "composer": {"acme/core", "wide/*"}})
	for _, tc := range []struct {
		eco, text string
		want      bool
	}{
		{"npm", "@acme/core", true}, {"npm", "'@acme/core@1.0.0'", true}, {"npm", "https://r.example/@ACME%2Fcore", true},
		{"npm", "@acme/core-utils", false}, {"npm", "@acme/corex", false}, {"npm", "x@acme/core", false}, {"npm", "@wide/anything", true}, {"npm", "@wider/x", false},
		{"python", "acme-core", true}, {"python", "Acme__Core>=1", true}, {"python", "acme.core==1", true},
		{"python", "acme-core-extra", false}, {"python", "my-acme-core", false}, {"python", "acmecore", false},
		{"go", "git.acme.example/team", true}, {"go", "git.acme.example/team/app/v2 v2.0.0", true},
		{"go", "git.acme.example/teams", false}, {"go", "mirror.example/git.acme.example/team", false},
		{"composer", "acme/core", true}, {"composer", "https://satis.example/acme/core/1.0.0.zip", true},
		{"composer", "acme/core-utils", false}, {"composer", "myacme/core", false}, {"composer", "wide/pkg", true}, {"composer", "wider/pkg", false},
	} {
		if got := p.mentions(tc.eco, tc.text); got != tc.want {
			t.Errorf("%s %q: %v", tc.eco, tc.text, got)
		}
	}
	// One character between two names belongs to both.
	if got := p.scrub("npm", "@acme/core @acme/core"); strings.Contains(got, "@acme") {
		t.Error(got)
	}
}

func TestTheInventoryOfGrypeHasNoPrivateComponent(t *testing.T) {
	const sbom = `{"bomFormat":"CycloneDX","components":[
	  {"name":"core","purl":"pkg:npm/%40acme/core@1.0.0"},{"name":"acme-core","purl":"pkg:pypi/acme-core@1.0.0"},
	  {"name":"git.acme.example/team/x","purl":"pkg:golang/git.acme.example/team/x@v1.0.0?type=module"},
	  {"name":"acme/core","purl":"pkg:composer/acme/core@1.0.0"},
	  {"name":"left-pad","purl":"pkg:npm/left-pad@1.3.0"},{"name":"acme-core","purl":"pkg:deb/acme-core@1.0.0"}]}`
	got := string(filterFor(t, acme).inventory([]byte(sbom)))
	hasNone(t, "inventory", got, "%40acme", "pypi/acme-core", "git.acme.example", "composer/acme/core")
	hasAll(t, "inventory", got, "CycloneDX", "left-pad", "pkg:deb/acme-core")
	for _, text := range []string{"not json", `{"components":{}}`} {
		if got := string(filterFor(t, acme).inventory([]byte(text))); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
	if got := string(filterFor(t, nil).inventory([]byte(sbom))); got != sbom {
		t.Error("an inventory without private names was rewritten")
	}
}
