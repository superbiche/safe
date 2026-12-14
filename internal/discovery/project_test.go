package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func expectSelection(t *testing.T, root string, pip bool, want ...Selection) {
	t.Helper()
	got, err := SelectProject(root, pip)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("SelectProject(%q, %t) = %v, %v, want %v", root, pip, got, err, want)
	}
}

func TestProjectMarkers(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		want  Selection
		names string
	}{
		{Selection{"npm", "npm-audit"}, "package.json package-lock.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb"},
		{Selection{"python", "pip-audit"}, "requirements.txt requirements-dev.txt requirements.lock pyproject.toml uv.lock poetry.lock Pipfile.lock"},
		{Selection{"php", "composer-audit"}, "composer.json composer.lock"},
		{Selection{"rust", "cargo-audit"}, "Cargo.toml Cargo.lock"},
		{Selection{"go", "govulncheck"}, "go.mod go.sum"},
	} {
		for _, name := range strings.Fields(tc.names) {
			put(t, root, name, "")
			expectSelection(t, root, false, tc.want)
			if err := os.Remove(filepath.Join(root, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, name := range []string{"npm-shrinkwrap.json", "requirements-extra.txt", "pom.xml", "app/go.mod", "package.json/other"} {
		put(t, root, name, "")
	}
	expectSelection(t, root, false)
	expectSelection(t, root, true, Selection{"python", "pip-audit"})
	if err := os.Symlink("app/go.mod", filepath.Join(root, "go.sum")); err != nil {
		t.Fatal(err)
	}
	expectSelection(t, root, false, Selection{"go", "govulncheck"})
}

func TestProjectSections(t *testing.T) {
	root := t.TempDir()
	put(t, root, "requirements.txt", "")
	put(t, root, "ii/package.json", "")
	put(t, root, "Cargo.toml", "")
	put(t, root, ".safe-audit", strings.Repeat("x", 70000)+"\n"+
		" \tecosystems: # comment\r\nnpm: false\nnpm:\vtrue\nnpm: FALSE\npython: false\n"+
		"ignore:\n- ii\n- Cargo.toml\nphp: true\nscanners:\nrust:alt.1_A-b#x\nrust: a/b\n"+
		"ecosystems:\nunknown:\nphp:\ftrue\n go : true\nn\x00pm: true\n"+
		"scanners:\nphp: npm-audit\nnpm: custom\nnpm: 'bad'\necosystems:\ngo:true")
	expectSelection(t, root, true, Selection{"npm", "custom"}, Selection{"php", "npm-audit"},
		Selection{"rust", "alt.1_A-b"}, Selection{"go", "govulncheck"})
	v := inventory(t, root, Options{})
	check(t, root, v.Manifests, ".safe-audit", "requirements.txt")
	// The root selection uses its own files, including ignored markers.
	// An override does not leak to a different root or a later reading.
	expectSelection(t, filepath.Join(root, "ii"), false, Selection{"npm", "npm-audit"})
	put(t, root, ".safe-audit", "ecosystems:\nrust: false\npython: false")
	expectSelection(t, root, true)
}

func TestProjectConfigLinks(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("settings", filepath.Join(root, ".safe-audit")); err != nil {
		t.Fatal(err)
	}
	expectSelection(t, root, false)
	put(t, root, "settings", "ecosystems:\nphp:true")
	expectSelection(t, root, false, Selection{"php", "composer-audit"})
	if err := os.Remove(filepath.Join(root, "settings")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".safe-audit", filepath.Join(root, "settings")); err != nil {
		t.Fatal(err)
	}
	if _, err := SelectProject(root, false); err == nil {
		t.Fatal("unreadable configuration accepted")
	}
}
