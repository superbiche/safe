//go:build linux

package cargo

import (
	"fmt"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/lane"
	"github.com/superbiche/safe/internal/tomlread"
)

// ForScan gives the project scan a Cargo.lock without the crates of other
// registries and of git repositories: no public service hears of them.
func (*command) ForScan(_ *lane.Run, name string, raw []byte) (filtered []byte, hidden int) {
	if name != lockName {
		return raw, 0
	}
	return onlyPublic(raw)
}

// onlyPublic writes the lockfile again without the other crates and without
// what depends on them. The project's own packages stay.
func onlyPublic(raw []byte) (filtered []byte, hidden int) {
	lock, err := readLock(raw)
	if err != nil {
		return nil, 1
	}
	others := slices.DeleteFunc(slices.Clone(lock.crates), func(c crate) bool { return c.public })
	if len(others) == 0 {
		return raw, 0
	}
	doc, err := tomlread.Parse(raw)
	if err != nil {
		return nil, len(others)
	}
	var out strings.Builder
	out.WriteString("version = 3\n")
	packages, _ := doc.Tables("package")
	for _, p := range packages {
		name, version, source := p.Text("name"), p.Text("version"), p.Text("source")
		if source != "" && !slices.Contains(cratesIO, source) {
			continue
		}
		fmt.Fprintf(&out, "\n[[package]]\nname = %s\nversion = %s\n", quote(name), quote(version))
		if source != "" {
			at := slices.IndexFunc(lock.crates, func(c crate) bool { return c.public && c.name == name && c.version == version })
			fmt.Fprintf(&out, "source = %s\nchecksum = %s\n", quote(source), quote(strings.TrimPrefix(lock.crates[at].hash, "sha256:")))
		}
		needs, _ := p.Strings("dependencies")
		out.WriteString("dependencies = [\n")
		for _, need := range needs {
			if !slices.ContainsFunc(others, func(c crate) bool { return c.namedBy(need) }) {
				out.WriteString(" " + quote(need) + ",\n")
			}
		}
		out.WriteString("]\n")
	}
	return []byte(out.String()), len(others)
}
