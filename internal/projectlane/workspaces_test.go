//go:build linux

package projectlane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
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

// Every reader of a manifest's `workspaces` gives a falsy value the same answer,
// "declares none", and refuses a truthy value of the wrong shape (ticket 2135):
// the pattern parser, the project's own reading, the reading of an ancestor of a
// project (non-strict) and of a workspace root (strict), and the admission.
func TestFalsyWorkspacesDeclareNone(t *testing.T) {
	for _, tc := range []struct {
		value string
		falsy bool
	}{
		{`null`, true},
		{`false`, true},
		{`""`, true},
		{`0`, true},
		{`-0`, true},
		{`0.0`, true},
		{` false `, true},
		{`true`, false},
		{`1`, false},
		{`-1`, false},
		{`0.5`, false},
		{`1e400`, false},
		{`-1e400`, false},
		{`" "`, false},
		{`"0"`, false},
		{`"false"`, false},
		{`"packages/*"`, false},
	} {
		t.Run(tc.value, func(t *testing.T) {
			manifest := `{"name":"root","version":"1.0.0","workspaces":` + tc.value + `}`
			dir := t.TempDir()
			file := filepath.Join(dir, "package.json")
			writeWSFile(t, file, manifest)
			writeWSFile(t, filepath.Join(dir, "packages/a/package.json"), `{"name":"a","version":"1.0.0"}`)

			has, patterns, reason, detail := ParseWorkspacePatterns([]byte(manifest))
			if tc.falsy && (has || len(patterns) != 0 || reason != "") || !tc.falsy && reason != ReasonWorkspaceMalformed {
				t.Errorf("ParseWorkspacePatterns = %v %v %q %q", has, patterns, reason, detail)
			}
			readers := map[string]func(snap string) (WorkspaceDiscovery, error){
				"discovery": func(snap string) (WorkspaceDiscovery, error) { return DiscoverWorkspaces(dir, snap, WorkspaceLimits{}) },
				"own check": func(string) (WorkspaceDiscovery, error) { return ProjectHasWorkspaces(dir, WorkspaceLimits{}) },
				"strict ancestor": func(snap string) (WorkspaceDiscovery, error) {
					return DiscoverWorkspaceAncestor(dir, snap, true, WorkspaceLimits{})
				},
				"ancestor": func(snap string) (WorkspaceDiscovery, error) {
					return DiscoverWorkspaceAncestor(dir, snap, false, WorkspaceLimits{})
				},
			}
			for name, read := range readers {
				snap := t.TempDir()
				doc, err := read(snap)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if tc.falsy && (!doc.Ok || doc.HasWorkspaces || len(doc.Candidates) != 0) {
					t.Errorf("%s: want ok=true has_workspaces=false, got %+v", name, doc)
				}
				if !tc.falsy && (doc.Ok || doc.Reason != ReasonWorkspaceMalformed) {
					t.Errorf("%s: want a workspace_malformed refusal, got %+v", name, doc)
				}
				if entries, _ := os.ReadDir(snap); len(entries) != 0 {
					t.Errorf("%s: %d entries in the snapshot of a manifest with no workspaces to read", name, len(entries))
				}
			}
			for _, allow := range []bool{false, true} {
				got, err := Admit(AdmitInput{ManifestFile: file, AllowWorkspaces: allow})
				if err != nil {
					t.Fatal(err)
				}
				if got.Ok != tc.falsy {
					t.Errorf("Admit(AllowWorkspaces=%v) = %+v, want ok=%v", allow, got, tc.falsy)
				}
			}
		})
	}
}

// A number no float64 holds is valid JSON: JSON.parse reads 1e400 as Infinity, and npm goes on to the
// manifest's workspaces. The reading of a project's ancestor took it for "not JSON" and answered
// "declares no workspaces", so a member below that root passed for a standalone project (ticket 3598).
// What npm's JSON.parse refuses is still skipped, and what strictjson refuses is still refused.
func TestAncestorNumberNoFloatHoldsIsNotASkip(t *testing.T) {
	const ws = `"workspaces":["packages/*"]`
	for _, tc := range []struct {
		name, manifest  string
		skipped, reason string // both empty: the workspaces are read
	}{
		{name: "before", manifest: `{"x":1e400,` + ws + `}`},
		{name: "negative", manifest: `{"x":-1e400,` + ws + `}`},
		{name: "after", manifest: `{` + ws + `,"x":1e400}`},
		{name: "nested", manifest: `{"config":{"a":[1,{"b":-1E+999}]},` + ws + `}`},
		{name: "beside the patterns", manifest: `{"workspaces":{"packages":["packages/*"],"x":1e400}}`},
		{name: "an ordinary number", manifest: `{"x":1e300,` + ws + `}`},
		{name: "no workspaces", manifest: `{"name":"plain","x":1e400}`, skipped: SkippedNoWorkspacesKey},
		{name: "falsy workspaces", manifest: `{"x":1e400,"workspaces":0}`, skipped: SkippedFalsyWorkspaces},
		{name: "an underflow is zero, as in JavaScript", manifest: `{"workspaces":1e-400}`, skipped: SkippedFalsyWorkspaces},
		{name: "the number alone", manifest: `1e400`, skipped: SkippedNotObject},
		{name: "in an array", manifest: `[1e400]`, skipped: SkippedNotObject},
		{name: "a truncated document", manifest: `{"x":1e400,` + ws, skipped: SkippedNotJSON},
		{name: "a second document", manifest: `{"x":1e400,` + ws + `}{}`, skipped: SkippedNotJSON},
		{name: "Infinity", manifest: `{"x":Infinity,` + ws + `}`, skipped: SkippedNotJSON},
		{name: "NaN", manifest: `{"x":NaN,` + ws + `}`, skipped: SkippedNotJSON},
		{name: "not a JSON number", manifest: `{"x":1e,` + ws + `}`, skipped: SkippedNotJSON},
		{name: "a leading plus", manifest: `{"x":+1e400,` + ws + `}`, skipped: SkippedNotJSON},
		{name: "workspaces twice", manifest: `{"x":1e400,` + ws + `,"workspaces":null}`, reason: ReasonWorkspaceMalformed},
		{name: "another member twice", manifest: `{"x":1e400,"x":1,` + ws + `}`, reason: ReasonWorkspaceMalformed},
		{name: "a second spelling", manifest: `{"x":1e400,` + ws + `,"Workspaces":[]}`, reason: ReasonWorkspaceMalformed},
		{name: "a byte-order mark", manifest: "\xEF\xBB\xBF" + `{"x":1e400,` + ws + `}`, reason: ReasonWorkspaceMalformed},
		{name: "among the patterns", manifest: `{"workspaces":["packages/*",1e400]}`, reason: ReasonWorkspaceMalformed},
		{name: "nested deeper than the reader goes", manifest: `{"x":` + strings.Repeat("[", 10001) + strings.Repeat("]", 10001) + `,` + ws + `}`,
			reason: ReasonWorkspaceMalformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeWSFile(t, filepath.Join(dir, "package.json"), tc.manifest)
			writeWSFile(t, filepath.Join(dir, "packages/a/package.json"), `{"name":"a","version":"1.0.0"}`)
			doc, err := DiscoverWorkspaceAncestor(dir, "", false, WorkspaceLimits{})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case tc.reason != "":
				if doc.Ok || doc.Reason != tc.reason {
					t.Fatalf("want a %s refusal, got %+v", tc.reason, doc)
				}
			case tc.skipped != "":
				if !doc.Ok || doc.HasWorkspaces || doc.Skipped != tc.skipped {
					t.Fatalf("want skipped=%s, got %+v", tc.skipped, doc)
				}
			default:
				if !doc.Ok || !doc.HasWorkspaces || doc.Skipped != "" || len(doc.Candidates) != 1 || doc.Candidates[0].Path != "packages/a" {
					t.Fatalf("want the workspace root and its member, got %+v", doc)
				}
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

func TestDiscoverWorkspaceAncestorNonStrictIgnoredShapes(t *testing.T) {
	// Each ignored shape is named in the answer (`skipped`): the gate holds the shapes of
	// the entry against what its listing saw, so a wrong or missing name would let a shape
	// that held only for the time of the read pass for one that stands.
	cases := []struct {
		name    string
		skipped string
		setup   func(t *testing.T, dir string)
	}{
		{name: "directory", skipped: SkippedNotRegular, setup: func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, "package.json"), 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "fifo", skipped: SkippedNotRegular, setup: func(t *testing.T, dir string) {
			if err := syscall.Mkfifo(filepath.Join(dir, "package.json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "dangling_symlink", skipped: SkippedDanglingSymlink, setup: func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(dir, "nowhere.json"), filepath.Join(dir, "package.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink_to_dir", skipped: SkippedSymlinkToNonRegular, setup: func(t *testing.T, dir string) {
			target := filepath.Join(dir, "real-dir")
			if err := os.Mkdir(target, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "package.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "symlink_target_unreachable", skipped: SkippedSymlinkTargetPermission, setup: func(t *testing.T, dir string) {
			locked := filepath.Join(dir, "locked")
			if err := os.Mkdir(locked, 0o755); err != nil {
				t.Fatal(err)
			}
			writeWSFile(t, filepath.Join(locked, "real.json"), `{"name":"root","workspaces":["packages/*"]}`)
			if err := os.Symlink(filepath.Join(locked, "real.json"), filepath.Join(dir, "package.json")); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(locked, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
		}},
		{name: "directory_not_openable", skipped: SkippedDirectoryPermission, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
			// search without read: the entry is reachable by its path, the directory cannot be opened
			if err := os.Chmod(dir, 0o111); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		}},
		{name: "unreadable_chmod000", skipped: SkippedManifestPermission, setup: func(t *testing.T, dir string) {
			p := filepath.Join(dir, "package.json")
			writeWSFile(t, p, `{"name":"root","workspaces":["packages/*"]}`)
			if err := os.Chmod(p, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
		}},
		{name: "not_json", skipped: SkippedNotJSON, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `not json {broken`)
		}},
		{name: "empty_file", skipped: SkippedNotJSON, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), ``)
		}},
		{name: "non_object_array", skipped: SkippedNotObject, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `["packages/*"]`)
		}},
		{name: "non_object_number", skipped: SkippedNotObject, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `42`)
		}},
		{name: "non_object_null", skipped: SkippedNotObject, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `null`)
		}},
		{name: "no_workspaces_key", skipped: SkippedNoWorkspacesKey, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","version":"1.0.0"}`)
		}},
		{name: "bom_without_workspaces_key", skipped: SkippedNoWorkspacesKey, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), "\xEF\xBB\xBF"+`{"name":"plain","version":"1.0.0"}`)
		}},
		{name: "duplicate_other_key_without_workspaces", skipped: SkippedNoWorkspacesKey, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"a","name":"b"}`)
		}},
		{name: "workspaces_null", skipped: SkippedFalsyWorkspaces, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","workspaces":null}`)
		}},
		{name: "workspaces_false", skipped: SkippedFalsyWorkspaces, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","workspaces":false}`)
		}},
		{name: "workspaces_empty_string", skipped: SkippedFalsyWorkspaces, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","workspaces":""}`)
		}},
		{name: "workspaces_zero", skipped: SkippedFalsyWorkspaces, setup: func(t *testing.T, dir string) {
			writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","workspaces":0}`)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if (tc.name == "unreadable_chmod000" || tc.name == "symlink_target_unreachable" || tc.name == "directory_not_openable") && os.Geteuid() == 0 {
				t.Skip("root bypasses permissions")
			}
			dir := t.TempDir()
			snap := t.TempDir()
			tc.setup(t, dir)
			doc, err := DiscoverWorkspaceAncestor(dir, snap, false, WorkspaceLimits{})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !doc.Ok || doc.HasWorkspaces {
				t.Fatalf("want ok=true has_workspaces=false, got doc=%+v", doc)
			}
			if doc.Skipped != tc.skipped {
				t.Fatalf("skipped = %q, want %q", doc.Skipped, tc.skipped)
			}
			entries, _ := os.ReadDir(snap)
			if len(entries) != 0 {
				t.Fatalf("snapshot should remain empty for skipped ancestor, got %d entries", len(entries))
			}
		})
	}
}

func TestDiscoverWorkspaceAncestorCannotTellAndStrictW(t *testing.T) {
	// The gate asks only about an ancestor whose package.json entry it has just
	// listed. One that is not there at the read changed under the check: it is
	// "cannot tell" in both modes, never "declares no workspaces" (ticket 2123,
	// review round 1: skipped, a workspace root was served without a pin under
	// a root whose manifest had been moved aside for the time of the read).
	t.Run("absent_manifest_refused_both_modes", func(t *testing.T) {
		for _, strict := range []bool{false, true} {
			dir := t.TempDir()
			snap := t.TempDir()
			doc, err := DiscoverWorkspaceAncestor(dir, snap, strict, WorkspaceLimits{})
			if err != nil || doc.Ok || doc.HasWorkspaces || doc.Reason != ReasonWorkspaceUnreadable || doc.Detail != AncestorManifestVanished {
				t.Fatalf("strict=%v: want a workspace_unreadable refusal saying the manifest vanished, got doc=%+v err=%v", strict, doc, err)
			}
			if entries, _ := os.ReadDir(snap); len(entries) != 0 {
				t.Fatalf("strict=%v: the snapshot of a refused ancestor holds %d entries", strict, len(entries))
			}
		}
	})
	t.Run("absent_or_replaced_directory_refused_both_modes", func(t *testing.T) {
		for _, strict := range []bool{false, true} {
			base := t.TempDir()
			gone := filepath.Join(base, "gone")
			file := filepath.Join(base, "file")
			writeWSFile(t, file, "not a directory")
			for _, dir := range []string{gone, file} {
				doc, err := DiscoverWorkspaceAncestor(dir, "", strict, WorkspaceLimits{})
				if err != nil || doc.Ok || doc.HasWorkspaces || doc.Reason != ReasonWorkspaceUnreadable || doc.Detail != AncestorDirectoryVanished {
					t.Fatalf("strict=%v dir=%s: want a workspace_unreadable refusal saying the directory vanished, got doc=%+v err=%v", strict, filepath.Base(dir), doc, err)
				}
			}
		}
	})
	t.Run("symlink_to_regular_file_refused_both_modes", func(t *testing.T) {
		dir := t.TempDir()
		realFile := filepath.Join(dir, "real.json")
		writeWSFile(t, realFile, `{"name":"root","workspaces":["packages/*"]}`)
		if err := os.Symlink(realFile, filepath.Join(dir, "package.json")); err != nil {
			t.Fatal(err)
		}
		for _, strict := range []bool{false, true} {
			doc, err := DiscoverWorkspaceAncestor(dir, "", strict, WorkspaceLimits{})
			if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceSymlink {
				t.Fatalf("strict=%v: want workspace_symlink refusal, got doc=%+v err=%v", strict, doc, err)
			}
		}
	})

	t.Run("bom_or_duplicate_key_with_workspaces_refused_not_skipped", func(t *testing.T) {
		for name, body := range map[string]string{
			"bom":          "\xEF\xBB\xBF" + `{"name":"root","workspaces":["packages/*"]}`,
			"dup_ws":       `{"name":"root","workspaces":null,"workspaces":["packages/*"]}`,
			"dup_other_ws": `{"name":"a","name":"b","workspaces":["packages/*"]}`,
		} {
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				writeWSFile(t, filepath.Join(dir, "package.json"), body)
				doc, err := DiscoverWorkspaceAncestor(dir, "", false, WorkspaceLimits{})
				if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceMalformed {
					t.Fatalf("want workspace_malformed refusal, got doc=%+v err=%v", doc, err)
				}
			})
		}
	})

	t.Run("truthy_malformed_workspaces_refused", func(t *testing.T) {
		for _, body := range []string{
			`{"name":"root","workspaces":true}`,
			`{"name":"root","workspaces":123}`,
			`{"name":"root","workspaces":"packages/*"}`,
		} {
			dir := t.TempDir()
			writeWSFile(t, filepath.Join(dir, "package.json"), body)
			doc, err := DiscoverWorkspaceAncestor(dir, "", false, WorkspaceLimits{})
			if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceMalformed {
				t.Fatalf("body=%s: want workspace_malformed refusal, got doc=%+v err=%v", body, doc, err)
			}
		}
	})

	t.Run("caps_refuse_on_ancestor", func(t *testing.T) {
		dir := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
		writeWSFile(t, filepath.Join(dir, "packages/a/package.json"), `{"name":"a"}`)
		writeWSFile(t, filepath.Join(dir, "packages/b/package.json"), `{"name":"b"}`)
		doc, err := DiscoverWorkspaceAncestor(dir, "", false, WorkspaceLimits{MaxMembers: 1})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap {
			t.Fatalf("want max_members cap refusal, got doc=%+v err=%v", doc, err)
		}
		doc, err = DiscoverWorkspaceAncestor(dir, "", false, WorkspaceLimits{MaxManifestBytes: 10})
		if err != nil || doc.Ok || doc.Reason != ReasonWorkspaceCap {
			t.Fatalf("want max_manifest_bytes cap refusal, got doc=%+v err=%v", doc, err)
		}
	})

	t.Run("strict_mode_refuses_unreadable_shapes_that_non_strict_skips", func(t *testing.T) {
		shapes := []struct {
			name   string
			reason string
			setup  func(t *testing.T, dir string)
		}{
			{name: "dangling_symlink", reason: ReasonWorkspaceSymlink, setup: func(t *testing.T, dir string) {
				if err := os.Symlink(filepath.Join(dir, "missing.json"), filepath.Join(dir, "package.json")); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "directory", reason: ReasonWorkspaceUnreadable, setup: func(t *testing.T, dir string) {
				if err := os.Mkdir(filepath.Join(dir, "package.json"), 0o755); err != nil {
					t.Fatal(err)
				}
			}},
			{name: "not_json", reason: ReasonWorkspaceMalformed, setup: func(t *testing.T, dir string) {
				writeWSFile(t, filepath.Join(dir, "package.json"), `not json`)
			}},
			{name: "unreadable_chmod000", reason: ReasonWorkspaceUnreadable, setup: func(t *testing.T, dir string) {
				p := filepath.Join(dir, "package.json")
				writeWSFile(t, p, `{"name":"root"}`)
				if err := os.Chmod(p, 0o000); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
			}},
		}
		for _, tc := range shapes {
			t.Run(tc.name, func(t *testing.T) {
				if tc.name == "unreadable_chmod000" && os.Geteuid() == 0 {
					t.Skip("root bypasses chmod 000")
				}
				dir := t.TempDir()
				tc.setup(t, dir)
				doc, err := DiscoverWorkspaceAncestor(dir, "", true, WorkspaceLimits{})
				if err != nil || doc.Ok || doc.Reason != tc.reason {
					t.Fatalf("strict %s: want reason=%s, got doc=%+v err=%v", tc.name, tc.reason, doc, err)
				}
			})
		}
	})

	t.Run("valid_ancestor_snapshots_superset", func(t *testing.T) {
		dir := t.TempDir()
		snap := t.TempDir()
		writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*","!packages/excluded"]}`)
		writeWSFile(t, filepath.Join(dir, "packages/alpha/package.json"), `{"name":"@ws/alpha"}`)
		writeWSFile(t, filepath.Join(dir, "packages/excluded/package.json"), `{"name":"excluded"}`)
		doc, err := DiscoverWorkspaceAncestor(dir, snap, false, WorkspaceLimits{})
		if err != nil || !doc.Ok || !doc.HasWorkspaces || len(doc.Candidates) != 2 {
			t.Fatalf("want ok=true has_workspaces=true 2 candidates, got doc=%+v err=%v", doc, err)
		}
		if _, err := os.Stat(filepath.Join(snap, "packages/alpha/package.json")); err != nil {
			t.Fatalf("missing snapshotted candidate: %v", err)
		}
	})
}

func TestProjectHasWorkspaces(t *testing.T) {
	dir := t.TempDir()
	writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"plain","version":"1.0.0"}`)
	doc, err := ProjectHasWorkspaces(dir, WorkspaceLimits{})
	if err != nil || !doc.Ok || doc.HasWorkspaces {
		t.Fatalf("plain: want ok=true has_workspaces=false, got doc=%+v err=%v", doc, err)
	}
	writeWSFile(t, filepath.Join(dir, "package.json"), `{"name":"root","workspaces":["packages/*"]}`)
	doc, err = ProjectHasWorkspaces(dir, WorkspaceLimits{})
	if err != nil || !doc.Ok || !doc.HasWorkspaces {
		t.Fatalf("ws: want ok=true has_workspaces=true, got doc=%+v err=%v", doc, err)
	}
}
