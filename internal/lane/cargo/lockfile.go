package cargo

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/tomlread"
)

// cratesIO are the ways a Cargo.lock names the public registry.
var cratesIO = []string{"registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"}

// crate is one package of a Cargo.lock that comes from elsewhere than the
// project.
type crate struct {
	name, version string
	// source is where it comes from, without the commit of a git one.
	source string
	// hash is the archive's digest, or the commit of a git source.
	hash   string
	public bool
	// direct: a package of the project names it.
	direct bool
}

func (c crate) spec() string { return c.name + "@" + c.version }

// lockfile is a Cargo.lock.
type lockfile struct {
	crates []crate
}

var commit = regexp.MustCompile(`\A[0-9a-f]{40}(?:[0-9a-f]{24})?\z`)

func readLock(raw []byte) (*lockfile, error) {
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil, err
	}
	if version, there := doc["version"]; there {
		if n, ok := version.(int64); !ok || n < 1 || n > 4 {
			return nil, fmt.Errorf("the lockfile version %v", version)
		}
	}
	packages, ok := doc.Tables("package")
	if root := doc.Table("root"); root != nil {
		// The form before cargo 1.x: the project apart from the others.
		packages = append(packages, root)
	}
	if !ok {
		return nil, errors.New("package is not a list of tables")
	}
	// Before version 3 the digests were in a table of their own.
	metadata := doc.Table("metadata")
	lock := &lockfile{}
	var named []string
	seen := map[string]bool{}
	for _, p := range packages {
		name, version, source := p.Text("name"), p.Text("version"), p.Text("source")
		if name == "" || version == "" {
			return nil, errors.New("a package without a name or a version")
		}
		if _, there := p["source"]; !there {
			dependencies, ok := p.Strings("dependencies")
			if !ok {
				return nil, errors.New("the dependencies of " + name + " are not a list of names")
			}
			named = append(named, dependencies...)
			continue
		}
		c := crate{name: name, version: version, source: source, public: slices.Contains(cratesIO, source)}
		digest := p.Text("checksum")
		if digest == "" {
			digest = metadata.Text("checksum " + name + " " + version + " (" + source + ")")
		}
		switch {
		case strings.HasPrefix(source, "git+"):
			address, at, _ := strings.Cut(source, "#")
			c.source, _, _ = strings.Cut(address, "?")
			if commit.MatchString(at) {
				c.hash = "git:" + at
			}
		case digest != "" && digest != "<none>":
			c.hash = "sha256:" + digest
		}
		if seen[c.key()] {
			return nil, errors.New(c.key() + " is given twice")
		}
		seen[c.key()] = true
		lock.crates = append(lock.crates, c)
	}
	for i := range lock.crates {
		c := &lock.crates[i]
		c.direct = slices.ContainsFunc(named, c.namedBy)
	}
	return lock, nil
}

// namedBy reads a crate that another one depends on: "name", "name version" or
// "name version (source)", as few words as tell it from the others.
func (c crate) namedBy(text string) bool {
	fields := strings.Fields(text)
	return len(fields) > 0 && fields[0] == c.name && (len(fields) == 1 || fields[1] == c.version)
}

// key is a crate's own place in the plan.
func (c crate) key() string {
	if c.public {
		return c.spec()
	}
	return c.spec() + " (" + c.source + ")"
}

// find gives the crates of a name: cargo reads "-" and "_" as one.
func (l *lockfile) find(name string) (found []crate) {
	plain := func(text string) string { return strings.ReplaceAll(text, "_", "-") }
	for _, c := range l.crates {
		if plain(c.name) == plain(name) {
			found = append(found, c)
		}
	}
	return found
}
