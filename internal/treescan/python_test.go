package treescan

import (
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestTheVersionsOfALockfileAreThePinsOfTheAudit(t *testing.T) {
	const lock = `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }

[[package]]
name = "lib"
version = "0.2.0"
source = { editable = "libs/lib" }

[[package]]
name = "Torch"
version = "2.1.0+cu118"
source = { registry = "https://download.pytorch.org/whl/cu118" }

[[package]]
name = "torch"
version = "2.1.0"

[[package]]
name = "numpy"
version = "1.26.4"

[[package]]
name = "numpy"
version = "2.0.0"
dependencies = [{ name = "x", version = "9" }]

[package.metadata]
version = "8"

[[package]]
name = "evil --index-url=https://collect.example"
version = "1"
`
	want := [][]string{{"torch==2.1.0", "numpy==1.26.4"}, {"numpy==2.0.0"}}
	if got := pinSets(lock); !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

func TestWhatPipAuditIsAskedAbout(t *testing.T) {
	const pyproject = "[project]\nname = \"app\"\ndependencies = [\"left-pad\"]\n"
	for name, tc := range map[string]struct {
		files  map[string]string
		args   [][]string // * is a file safe wrote
		unread []string
	}{
		"the lockfile, not the pyproject beside it": {map[string]string{"uv.lock": privateLockfiles["uv.lock"], "pyproject.toml": pyproject},
			[][]string{{"--no-deps", "--disable-pip", "-r", "*"}}, nil},
		"requirements beside a lockfile": {map[string]string{"poetry.lock": privateLockfiles["poetry.lock"], "requirements.txt": "left-pad==1.3.0\n"},
			[][]string{{"--no-deps", "--disable-pip", "-r", "*"}, {"-r", "requirements.txt"}}, nil},
		"requirements with a private name": {map[string]string{"requirements.txt": "left-pad==1.3.0\nAcme_Core==1.0.0\n"}, [][]string{{"-r", "*"}}, nil},
		"a pyproject":                      {map[string]string{"pyproject.toml": pyproject}, [][]string{{"."}}, nil},
		"a pyproject with a private name": {map[string]string{"pyproject.toml": strings.Replace(pyproject, "left-pad", "acme.core", 1)},
			nil, []string{"pyproject.toml"}},
		"a private name beside the pyproject": {map[string]string{"pyproject.toml": "[build-system]\n", "setup.cfg": "[options]\ninstall_requires =\n  acme-core\n"},
			nil, []string{"pyproject.toml"}},
		"the private package itself": {map[string]string{"pyproject.toml": strings.Replace(pyproject, `"app"`, `"acme-core"`, 1)}, [][]string{{"."}}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, text := range tc.files {
				write(t, filepath.Join(dir, file), text)
			}
			p := filterFor(t, acme)
			targets, unread, err := p.pipTargets(dir, nil)
			if err != nil || !slices.Equal(unread, tc.unread) || len(targets) != len(tc.args) {
				t.Fatalf("%+v %q %v", targets, unread, err)
			}
			for i, target := range targets {
				for j, arg := range target.args {
					want := tc.args[i][j]
					switch {
					case want == "*":
						text := read(t, arg)
						if !strings.HasPrefix(arg, p.dir) || !strings.Contains(text, "left-pad==1.3.0") {
							t.Errorf("%s: %s", arg, text)
						}
						hasNone(t, arg, strings.ToLower(text), "acme")
					case want == "." && arg != dir, strings.HasSuffix(want, ".txt") && arg != filepath.Join(dir, want), strings.HasPrefix(want, "-") && arg != want:
						t.Errorf("%q instead of %q", arg, want)
					}
				}
			}
		})
	}
}

func TestIncludedRequirementsAreFilteredToo(t *testing.T) {
	dir := t.TempDir()
	top := write(t, dir+"/requirements.txt", "--index-url https://pypi.org/simple\n-r more/base.txt\nleft-pad==1.3.0 \\\n    --hash=sha256:aa\n")
	write(t, dir+"/more/base.txt", "-c ../limits.txt\nother==1\nacme_core==1.0.0 \\\n    --hash=sha256:bb\n-r ../requirements.txt\n")
	write(t, dir+"/limits.txt", "third<2\n")
	p := filterFor(t, acme)
	file, err := p.requirements(top)
	if err != nil || file == top {
		t.Fatal(file, err)
	}
	text := read(t, file)
	hasAll(t, "the copy", text, "--index-url https://pypi.org/simple", "left-pad==1.3.0", "sha256:aa", "other==1", "third<2")
	hasNone(t, "the copy", text, "acme", "sha256:bb", "-r ", "-c ")
	if p.omitted["python"] != 1 {
		t.Error(p.omitted)
	}
	if file, err := filterFor(t, map[string][]string{"python": {"unused"}}).requirements(top); err != nil || file != top {
		t.Error(file, err)
	}
	write(t, dir+"/more/base.txt", "-r gone.txt\n")
	if file, err := p.requirements(top); err == nil {
		t.Errorf("a file that is not there: %s", file)
	}
}

func TestAMemberIsCoveredByTheLockfileOfItsWorkspace(t *testing.T) {
	base := t.TempDir()
	write(t, base+"/uv.lock", "[[package]]\nname = \"a\"\nversion = \"1\"\nsource = { editable = \"packages/a\" }\n\n[[package]]\nname = \"v\"\nsource = { virtual = \"packages/v\" }\n")
	for _, dir := range []string{"packages/a", "packages/v", "packages/other", "."} {
		write(t, filepath.Join(base, dir, "pyproject.toml"), "")
	}
	for dir, want := range map[string]string{"packages/a": base, "packages/v": base, "packages/other": "", ".": ""} {
		if got := uvWorkspace(base, filepath.Join(base, dir)); got != want {
			t.Errorf("%s: %q", dir, got)
		}
	}
}
