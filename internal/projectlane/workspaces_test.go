//go:build linux

package projectlane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func writeWSFile(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoverWorkspacesNoWorkspaces(t *testing.T) {
	dir := t.TempDir()
	writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","version":"1.0.0"}`)
	doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !doc.Ok || doc.HasWorkspaces || len(doc.Candidates) != 0 {
		t.Fatalf("got %+v, want ok=true has_workspaces=false candidates=0", doc)
	}
}

func TestDiscoverWorkspacesPatternShapesAndSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		patterns string
		want     []string
	}{
		{"plain", `["packages/alpha"]`, []string{"packages/alpha"}},
		{"star", `["packages/*"]`, []string{"packages/alpha", "packages/beta"}},
		{"globstar", `["packages/**"]`, []string{"packages/alpha", "packages/beta", "packages/nested/deep"}},
		{"braces", `["{apps,packages}/*"]`, []string{"apps/web", "packages/alpha", "packages/beta", "packages/nested/deep"}},
		{"negation_superset", `["packages/*", "!packages/beta"]`, []string{"packages/alpha", "packages/beta"}},
		{"object_form", `{"packages":["packages/*"]}`, []string{"packages/alpha", "packages/beta"}},
		{"leading_dot_slash", `["./packages/*"]`, []string{"packages/alpha", "packages/beta"}},
		{"trailing_slash", `["packages/*/"]`, []string{"packages/alpha", "packages/beta"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			snap := t.TempDir()
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","version":"1.0.0","workspaces":`+tc.patterns+`}`)
			writeWSFile(t, filepath.Join(dir, "packages/alpha/package.json"), `{"name":"@ws/alpha","version":"1.0.0"}`)
			writeWSFile(t, filepath.Join(dir, "packages/beta/package.json"), `{"name":"@ws/beta","version":"1.0.0"}`)
			writeWSFile(t, filepath.Join(dir, "packages/nested/deep/package.json"), `{"name":"@ws/deep","version":"1.0.0"}`)
			writeWSFile(t, filepath.Join(dir, "apps/web/package.json"), `{"name":"@ws/web","version":"1.0.0"}`)
			// Must be pruned even under root/globstar walks.
			writeWSFile(t, filepath.Join(dir, "node_modules/fake/package.json"), `{"name":"fake","version":"1.0.0"}`)
			writeWSFile(t, filepath.Join(dir, ".git/fake/package.json"), `{"name":"gitfake","version":"1.0.0"}`)

			doc, err := DiscoverWorkspaces(dir, snap, WorkspaceLimits{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !doc.Ok || !doc.HasWorkspaces {
				t.Fatalf("want ok+has_workspaces, got %+v", doc)
			}
			var got []string
			for _, c := range doc.Candidates {
				got = append(got, c.Path)
				raw, rerr := os.ReadFile(filepath.Join(snap, filepath.FromSlash(c.Manifest)))
				if rerr != nil {
					t.Fatalf("snapshot missing %s: %v", c.Manifest, rerr)
				}
				if digestOf(raw) != c.SHA256 {
					t.Fatalf("digest mismatch for %s: got %s want %s", c.Manifest, digestOf(raw), c.SHA256)
				}
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("candidates=%v want %v", got, tc.want)
			}
		})
	}
}

func TestDiscoverWorkspacesUnsafePatternsRefuse(t *testing.T) {
	bad := []string{
		`["../outside"]`,
		`["packages/../outside"]`,
		`["..\\outside"]`,
		`["node_modules/*"]`,
		`["packages/node_modules/*"]`,
		`[".git/*"]`,
		`[".safe-bind-abc/*"]`,
		`[""]`,
		`["."]`,
		`["/"]`,
		`["packages/\u0007bad"]`,
		`123`,
		`{"packages":123}`,
	}
	for _, pat := range bad {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":`+pat+`}`)
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil {
			t.Fatalf("pattern %s: unexpected error %v", pat, err)
		}
		if doc.Ok {
			t.Fatalf("pattern %s: expected refusal, got ok (%+v)", pat, doc)
		}
	}
}

func TestDiscoverWorkspacesSymlinksRefuse(t *testing.T) {
	t.Run("symlinked_root_manifest", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		writeWSFile(t, filepath.Join(outside, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(dir, "package.json")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
			t.Fatalf("want symlink refusal for root manifest, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("symlinked_member_dir", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		writeWSFile(t, filepath.Join(outside, "package.json"), `{"name":"ext","version":"1.0.0"}`)
		if err := os.MkdirAll(filepath.Join(dir, "packages"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(dir, "packages/ext")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
			t.Fatalf("want symlink refusal, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("symlinked_prefix", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		if err := os.Symlink(outside, filepath.Join(dir, "packages")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
			t.Fatalf("want symlink refusal, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("symlinked_manifest", func(t *testing.T) {
		dir := t.TempDir()
		outside := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		writeWSFile(t, filepath.Join(outside, "package.json"), `{"name":"ext","version":"1.0.0"}`)
		if err := os.MkdirAll(filepath.Join(dir, "packages/a"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "package.json"), filepath.Join(dir, "packages/a/package.json")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
			t.Fatalf("want symlink refusal, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("dangling_symlink_in_prefix", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		if err := os.MkdirAll(filepath.Join(dir, "packages"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/nonexistent/target", filepath.Join(dir, "packages/dangling")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
			t.Fatalf("want symlink refusal, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("regular_file_symlink_ignored", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/**"]}`)
		writeWSFile(t, filepath.Join(dir, "README.md"), "hello")
		writeWSFile(t, filepath.Join(dir, "packages/a/package.json"), `{"name":"a","version":"1.0.0"}`)
		if err := os.Symlink("../../README.md", filepath.Join(dir, "packages/a/README.md")); err != nil {
			t.Fatal(err)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{})
		if err != nil || !doc.Ok || len(doc.Candidates) != 1 {
			t.Fatalf("harmless file symlink should pass, got doc=%+v err=%v", doc, err)
		}
	})
}

func TestDiscoverWorkspacesCapsNamedWithCount(t *testing.T) {
	t.Run("max_dirs", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		for _, n := range []string{"a", "b", "c", "d"} {
			writeWSFile(t, filepath.Join(dir, "packages", n, "package.json"), `{"name":"`+n+`"}`)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{MaxDirs: 3})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap || !strings.Contains(doc.Detail, "max_dirs") || !strings.Contains(doc.Detail, "4 > 3") {
			t.Fatalf("want max_dirs cap refusal naming count, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("max_members", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		for _, n := range []string{"a", "b", "c"} {
			writeWSFile(t, filepath.Join(dir, "packages", n, "package.json"), `{"name":"`+n+`"}`)
		}
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{MaxMembers: 2})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap || !strings.Contains(doc.Detail, "max_members") || !strings.Contains(doc.Detail, "3 > 2") {
			t.Fatalf("want max_members cap refusal naming count, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("max_depth_unbounded", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/**"]}`)
		writeWSFile(t, filepath.Join(dir, "packages/a/b/c/package.json"), `{"name":"deep"}`)
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{MaxDepth: 3})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap || !strings.Contains(doc.Detail, "max_depth") || !strings.Contains(doc.Detail, "4 > 3") {
			t.Fatalf("want max_depth cap refusal naming count, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("max_manifest_bytes", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		writeWSFile(t, filepath.Join(dir, "packages/a/package.json"), `{"name":"a","description":"`+strings.Repeat("x", 200)+`"}`)
		doc, err := DiscoverWorkspaces(dir, "", WorkspaceLimits{MaxManifestBytes: 128})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap || !strings.Contains(doc.Detail, "max_manifest_bytes") {
			t.Fatalf("want max_manifest_bytes cap refusal, got doc=%+v err=%v", doc, err)
		}
	})
}

func TestExtractMemberBins(t *testing.T) {
	bins, dirBin, bad, err := ExtractMemberBins([]byte(`{"name":"a","bin":"./cli.js"}`))
	if err != nil || dirBin || len(bad) != 0 || !reflect.DeepEqual(bins, []string{"cli.js"}) {
		t.Fatalf("string bin: got bins=%v dirBin=%v bad=%+v err=%v", bins, dirBin, bad, err)
	}
	bins, dirBin, bad, err = ExtractMemberBins([]byte(`{"name":"a","bin":{"x":"bin/x.js","abs":"/usr/bin/x","esc":"../escape.js","inner_dotdot":"bin/../cli.js","nm":"node_modules/y.js","num":42}}`))
	if err != nil || dirBin || !reflect.DeepEqual(bins, []string{"bin/x.js"}) || len(bad) != 5 {
		t.Fatalf("object bin: got bins=%v dirBin=%v bad=%+v err=%v", bins, dirBin, bad, err)
	}
	_, dirBin, bad, err = ExtractMemberBins([]byte(`{"name":"a","bin":["cli.js"]}`))
	if err != nil || dirBin || len(bad) != 1 || bad[0].Entry != "bin" {
		t.Fatalf("array bin: got bad=%+v err=%v", bad, err)
	}
	bins, dirBin, bad, err = ExtractMemberBins([]byte(`{"name":"a","bin":"cli.js","directories":{"bin":"./bin"}}`))
	if err != nil || !dirBin || len(bad) != 0 || !reflect.DeepEqual(bins, []string{"cli.js"}) {
		t.Fatalf("directories.bin alongside bin: want dirBin=true bins=[cli.js], got bins=%v dirBin=%v bad=%+v err=%v", bins, dirBin, bad, err)
	}
	bins, dirBin, bad, err = ExtractMemberBins([]byte(`{"name":"a","bin":{"nl":"bin/a\nb.js","cr":"bin/a\rb.js","tab":"bin/a\tb.js","nul":"bin/a\u0000b.js","del":"bin/a\u007fb.js"}}`))
	if err != nil || dirBin || len(bins) != 0 || len(bad) != 5 {
		t.Fatalf("control-char bins: want 0 bins and 5 bad, got bins=%v dirBin=%v bad=%+v err=%v", bins, dirBin, bad, err)
	}
}

func TestValidWorkspaceRelCharacterRule(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "workspace_rel_parity.json"))
	if err != nil {
		t.Fatalf("read parity table: %v", err)
	}
	var rows []struct {
		Label string `json:"label"`
		Path  string `json:"path"`
		Want  bool   `json:"want"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("parse parity table: %v", err)
	}
	if len(rows) < 20 {
		t.Fatalf("parity table unexpectedly small: %d rows", len(rows))
	}
	seen := map[string]bool{}
	for _, r := range rows {
		if seen[r.Label] {
			t.Errorf("duplicate parity row label %q", r.Label)
		}
		seen[r.Label] = true
		if got := ValidWorkspaceRel(r.Path); got != r.Want {
			t.Errorf("%s: ValidWorkspaceRel(%q) = %v, want %v", r.Label, r.Path, got, r.Want)
		}
	}
}
