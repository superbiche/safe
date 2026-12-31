package projectlane

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

func openTestModules(t *testing.T) (string, *os.Root) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "node_modules")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir node_modules: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	return dir, root
}

func writeToolPkg(t *testing.T, base, relDir, name, version string) {
	t.Helper()
	raw, err := json.Marshal(map[string]string{
		"name":    name,
		"version": version,
	})
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	writeToolRawManifest(t, base, relDir, raw)
}

func writeToolRawManifest(t *testing.T, base, relDir string, raw []byte) {
	t.Helper()
	dir := filepath.Join(base, filepath.FromSlash(relDir))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", relDir, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), raw, 0o644); err != nil {
		t.Fatalf("write package.json in %s: %v", relDir, err)
	}
}

func symlinkTool(t *testing.T, base, linkRel, target string) {
	t.Helper()
	linkPath := filepath.Join(base, filepath.FromSlash(linkRel))
	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		t.Fatalf("mkdir parent for %s: %v", linkRel, err)
	}
	if err := os.Symlink(target, linkPath); err != nil {
		t.Fatalf("symlink %s -> %s: %v", linkRel, target, err)
	}
}

func assertToolManifests(t *testing.T, got, want []ToolManifest) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ToolManifests mismatch:\n got: %#v\nwant: %#v", got, want)
	}
	for i, m := range got {
		if m.Status != "read" && (m.Name != "" || m.Version != "") {
			t.Fatalf("result[%d] with status %q leaked identity: %#v", i, m.Status, m)
		}
	}
}

func TestToolManifestNestedScopedAndPlain(t *testing.T) {
	t.Run("plain launcher with nested plain and scoped companions", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "esbuild", "esbuild", "0.25.0")
		writeToolPkg(t, base, "esbuild/node_modules/@esbuild/linux-x64", "@esbuild/linux-x64", "0.25.0")
		writeToolPkg(t, base, "esbuild/node_modules/esbuild-helper", "esbuild-helper", "1.2.3")

		got, err := ToolManifests(context.Background(), root, "esbuild", []string{"@esbuild/linux-x64", "esbuild-helper"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "esbuild", Version: "0.25.0", Status: "read"},
			{Name: "@esbuild/linux-x64", Version: "0.25.0", Status: "read"},
			{Name: "esbuild-helper", Version: "1.2.3", Status: "read"},
		})
	})

	t.Run("scoped launcher with nested companions and no keys", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "@openai/codex", "@openai/codex", "0.180.0")
		writeToolPkg(t, base, "@openai/codex/node_modules/codex-linux-x64", "@openai/codex", "0.180.0-linux-x64")
		writeToolPkg(t, base, "@openai/codex/node_modules/@openai/codex-darwin-arm64", "@openai/codex-darwin-arm64", "0.180.0")

		got, err := ToolManifests(context.Background(), root, "@openai/codex", []string{"codex-linux-x64", "@openai/codex-darwin-arm64"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "@openai/codex", Version: "0.180.0", Status: "read"},
			{Name: "@openai/codex", Version: "0.180.0-linux-x64", Status: "read"},
			{Name: "@openai/codex-darwin-arm64", Version: "0.180.0", Status: "read"},
		})

		onlyLauncher, err := ToolManifests(context.Background(), root, "@openai/codex", nil)
		if err != nil {
			t.Fatalf("ToolManifests nil keys error: %v", err)
		}
		assertToolManifests(t, onlyLauncher, []ToolManifest{
			{Name: "@openai/codex", Version: "0.180.0", Status: "read"},
		})
	})
}

func TestToolManifestSiblingAndHoisted(t *testing.T) {
	t.Run("hoisted companions at root with nested scope holding another package", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "@openai/codex", "@openai/codex", "0.180.0")
		// Nested @openai scope exists for a different package; companion is hoisted.
		writeToolPkg(t, base, "@openai/codex/node_modules/@openai/other", "@openai/other", "1.0.0")
		writeToolPkg(t, base, "@openai/codex-linux-x64", "@openai/codex-linux-x64", "0.180.0")
		writeToolPkg(t, base, "plain-helper", "plain-helper", "2.0.0")

		got, err := ToolManifests(context.Background(), root, "@openai/codex", []string{"@openai/codex-linux-x64", "plain-helper"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "@openai/codex", Version: "0.180.0", Status: "read"},
			{Name: "@openai/codex-linux-x64", Version: "0.180.0", Status: "read"},
			{Name: "plain-helper", Version: "2.0.0", Status: "read"},
		})
	})

	t.Run("nested beats hoisted", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "tool/node_modules/native-bin", "native-bin", "1.0.0-nested")
		writeToolPkg(t, base, "native-bin", "native-bin", "1.0.0-hoisted")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"native-bin"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Name: "native-bin", Version: "1.0.0-nested", Status: "read"},
		})
	})

	t.Run("searches physical launcher ancestors not link spelling", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, ".store/pkg-a/node_modules/@scope/tool", "@scope/tool", "1.0.0")
		writeToolPkg(t, base, ".store/pkg-a/node_modules/sibling-bin", "sibling-bin", "1.0.0-physical")
		// Decoy under link spelling's parent scope must never be consulted.
		writeToolPkg(t, base, "@scope/node_modules/sibling-bin", "sibling-bin", "9.9.9-link-decoy")
		writeToolPkg(t, base, "@scope/node_modules/decoy-only", "decoy-only", "9.9.9-link-decoy")
		// Top-level hoisted companion is still reachable after physical ancestors.
		writeToolPkg(t, base, "hoisted-bin", "hoisted-bin", "1.0.0-root")
		symlinkTool(t, base, "@scope/tool", "../.store/pkg-a/node_modules/@scope/tool")

		got, err := ToolManifests(context.Background(), root, "@scope/tool", []string{"sibling-bin", "decoy-only", "hoisted-bin"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "@scope/tool", Version: "1.0.0", Status: "read"},
			{Name: "sibling-bin", Version: "1.0.0-physical", Status: "read"},
			{Status: "missing"},
			{Name: "hoisted-bin", Version: "1.0.0-root", Status: "read"},
		})
	})
}

func TestToolManifestAubeLayout(t *testing.T) {
	t.Run("a directory named node_modules is not itself a package root", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, ".store/node_modules/tool", "tool", "1.0.0")
		symlinkTool(t, base, "tool", ".store/node_modules/tool")
		writeToolPkg(t, base, ".store/node_modules/node_modules/comp", "comp", "2.0.0")
		writeToolPkg(t, base, ".store/node_modules/comp", "comp", "1.0.0")
		got, err := ToolManifests(t.Context(), root, "tool", []string{"comp"})
		if err != nil {
			t.Fatal(err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Name: "comp", Version: "1.0.0", Status: "read"},
		})
	})

	t.Run("scoped and alias sibling symlinks inside root", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolRawManifest(t, base, ".mise/@openai+codex@0.180.0/node_modules/@openai/codex", []byte(`{
			"name": "@openai/codex",
			"version": "0.180.0",
			"bin": {"codex": "bin/codex.js"},
			"optionalDependencies": {"codex-linux-x64": "npm:@openai/codex@0.180.0-linux-x64"}
		}`))
		writeToolRawManifest(t, base, ".mise/@openai+codex-linux-x64@0.180.0-linux-x64/node_modules/@openai/codex-linux-x64", []byte(`{
			"name": "@openai/codex",
			"version": "0.180.0-linux-x64",
			"os": ["linux"],
			"cpu": ["x64"]
		}`))
		writeToolPkg(t, base, "@openai+codex-linux-arm64@0.180.0-linux-arm64/node_modules/@openai/codex-linux-arm64", "@openai/codex", "0.180.0-linux-arm64")

		symlinkTool(t, base, "@openai/codex", "../.mise/@openai+codex@0.180.0/node_modules/@openai/codex")
		symlinkTool(t, base, ".mise/@openai+codex@0.180.0/node_modules/@openai/codex-linux-x64", "../../../@openai+codex-linux-x64@0.180.0-linux-x64/node_modules/@openai/codex-linux-x64")
		symlinkTool(t, base, ".mise/@openai+codex@0.180.0/node_modules/codex-linux-x64", "../../@openai+codex-linux-x64@0.180.0-linux-x64/node_modules/@openai/codex-linux-x64")
		symlinkTool(t, base, ".mise/@openai+codex@0.180.0/node_modules/codex-linux-arm64", "../../../@openai+codex-linux-arm64@0.180.0-linux-arm64/node_modules/@openai/codex-linux-arm64")

		// Hoisted competing version must lose to the physical Aube sibling.
		writeToolPkg(t, base, "codex-linux-x64", "@openai/codex", "0.179.0-hoisted")

		got, err := ToolManifests(context.Background(), root, "@openai/codex", []string{
			"@openai/codex-linux-x64",
			"codex-linux-x64",
			"codex-linux-arm64",
			"codex-darwin-arm64",
		})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "@openai/codex", Version: "0.180.0", Status: "read"},
			{Name: "@openai/codex", Version: "0.180.0-linux-x64", Status: "read"},
			{Name: "@openai/codex", Version: "0.180.0-linux-x64", Status: "read"},
			{Name: "@openai/codex", Version: "0.180.0-linux-arm64", Status: "read"},
			{Status: "missing"},
		})
	})

	t.Run("relative symlink at scope directory", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, ".mise/scopes/@openai/codex", "@openai/codex", "0.180.0")
		writeToolPkg(t, base, ".mise/scopes/node_modules/codex-linux-x64", "@openai/codex", "0.180.0-linux-x64")
		symlinkTool(t, base, "@openai", "./.mise/scopes/@openai")

		got, err := ToolManifests(context.Background(), root, "@openai/codex", []string{"codex-linux-x64"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "@openai/codex", Version: "0.180.0", Status: "read"},
			{Name: "@openai/codex", Version: "0.180.0-linux-x64", Status: "read"},
		})
	})
}

func TestToolManifestMissingAndUnresolved(t *testing.T) {
	t.Run("missing launcher leaves companions unresolved", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "comp-a", "comp-a", "1.0.0")

		got, err := ToolManifests(context.Background(), root, "@openai/codex", []string{"comp-a", "comp-b"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Status: "missing"},
			{Status: "unresolved"},
			{Status: "unresolved"},
		})
	})

	t.Run("present launcher dir without manifest is unreadable and leaves companions unresolved", func(t *testing.T) {
		base, root := openTestModules(t)
		if err := os.MkdirAll(filepath.Join(base, "tool"), 0o755); err != nil {
			t.Fatalf("mkdir tool: %v", err)
		}
		writeToolPkg(t, base, "comp-a", "comp-a", "1.0.0")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"comp-a"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Status: "unreadable"},
			{Status: "unresolved"},
		})
	})

	t.Run("missing companion differs from empty companion directory", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		if err := os.MkdirAll(filepath.Join(base, "tool", "node_modules", "empty-comp"), 0o755); err != nil {
			t.Fatalf("mkdir empty-comp: %v", err)
		}

		got, err := ToolManifests(context.Background(), root, "tool", []string{"absent-comp", "empty-comp"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Status: "missing"},
			{Status: "unreadable"},
		})
	})
}

func TestToolManifestNearestWrongNeverSkipped(t *testing.T) {
	t.Run("nearer conflicting identity is returned instead of higher valid one", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "tool/node_modules/comp", "wrong-pkg", "9.9.9")
		writeToolPkg(t, base, "comp", "comp", "1.0.0")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"comp"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Name: "wrong-pkg", Version: "9.9.9", Status: "read"},
		})
	})

	t.Run("nearer missing manifest malformed manifest and broken link block higher valid companion", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		// Valid hoisted fallbacks for all three.
		writeToolPkg(t, base, "no-manifest", "no-manifest", "1.0.0")
		writeToolPkg(t, base, "bad-json", "bad-json", "1.0.0")
		writeToolPkg(t, base, "broken-link", "broken-link", "1.0.0")

		if err := os.MkdirAll(filepath.Join(base, "tool", "node_modules", "no-manifest"), 0o755); err != nil {
			t.Fatalf("mkdir no-manifest: %v", err)
		}
		writeToolRawManifest(t, base, "tool/node_modules/bad-json", []byte("{broken"))
		symlinkTool(t, base, "tool/node_modules/broken-link", "../../../../outside")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"no-manifest", "bad-json", "broken-link"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Status: "unreadable"},
			{Status: "unreadable"},
			{Status: "unreadable"},
		})
	})

	t.Run("invalid nearer node_modules entry blocks higher hoisted companion", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "comp", "comp", "1.0.0")
		symlinkTool(t, base, "tool/node_modules", "../../../outside")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"comp"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Status: "unreadable"},
		})
	})
}

func TestToolManifestInvalidSymlinks(t *testing.T) {
	t.Run("rejects absolute escaping looping dangling non-dir and chained symlinks", func(t *testing.T) {
		outer := t.TempDir()
		outsidePkg := filepath.Join(outer, "outside-pkg")
		writeToolPkg(t, outer, "outside-pkg", "outside-pkg", "1.0.0")

		base := filepath.Join(outer, "node_modules")
		if err := os.MkdirAll(base, 0o755); err != nil {
			t.Fatalf("mkdir node_modules: %v", err)
		}
		root, err := os.OpenRoot(base)
		if err != nil {
			t.Fatalf("OpenRoot: %v", err)
		}
		t.Cleanup(func() { _ = root.Close() })

		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "real-inside", "real-inside", "1.0.0")
		if err := os.WriteFile(filepath.Join(base, "plain-file"), []byte("hi"), 0o644); err != nil {
			t.Fatalf("write plain-file: %v", err)
		}

		symlinkTool(t, base, "abs-inside", filepath.Join(base, "real-inside"))
		symlinkTool(t, base, "abs-outside", outsidePkg)
		symlinkTool(t, base, "rel-escape", "../outside-pkg")
		// Clamping ".." to the root would silently resolve the inside copy.
		symlinkTool(t, base, "escape-clamp", "../real-inside")
		symlinkTool(t, base, "escape-return", "../node_modules/real-inside")
		symlinkTool(t, base, "self-loop", "self-loop")
		symlinkTool(t, base, "loop-a", "loop-b")
		symlinkTool(t, base, "loop-b", "loop-a")
		symlinkTool(t, base, "dangling", "does-not-exist")
		symlinkTool(t, base, "to-file", "plain-file")
		symlinkTool(t, base, "double-slash", "real-inside//")
		symlinkTool(t, base, "trailing-slash", "real-inside/")

		// Chain exceeding maxToolManifestSymlinks.
		for i := 0; i <= maxToolManifestSymlinks; i++ {
			name := fmt.Sprintf("chain-%02d", i)
			target := fmt.Sprintf("chain-%02d", i+1)
			if i == maxToolManifestSymlinks {
				target = "real-inside"
			}
			symlinkTool(t, base, name, target)
		}

		keys := []string{
			"abs-inside",
			"abs-outside",
			"rel-escape",
			"escape-clamp",
			"escape-return",
			"self-loop",
			"loop-a",
			"dangling",
			"to-file",
			"double-slash",
			"trailing-slash",
			"chain-00",
		}
		got, err := ToolManifests(context.Background(), root, "tool", keys)
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		want := make([]ToolManifest, 1+len(keys))
		want[0] = ToolManifest{Name: "tool", Version: "1.0.0", Status: "read"}
		for i := range keys {
			want[1+i] = ToolManifest{Status: "unreadable"}
		}
		assertToolManifests(t, got, want)
	})

	t.Run("rejects symlinked package.json", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "real", "real", "1.0.0")
		if err := os.MkdirAll(filepath.Join(base, "sym-manifest"), 0o755); err != nil {
			t.Fatalf("mkdir sym-manifest: %v", err)
		}
		symlinkTool(t, base, "sym-manifest/package.json", "../real/package.json")

		got, err := ToolManifests(context.Background(), root, "tool", []string{"sym-manifest"})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Status: "unreadable"},
		})
	})

	t.Run("does not silently clean dotdot across symlinks or missing segments", func(t *testing.T) {
		base, root := openTestModules(t)
		writeToolPkg(t, base, "tool", "tool", "1.0.0")
		writeToolPkg(t, base, "target", "target", "9.9.9-root-decoy")
		writeToolPkg(t, base, "sub/target", "target", "1.0.0-physical")
		if err := os.MkdirAll(filepath.Join(base, "sub", "deep"), 0o755); err != nil {
			t.Fatalf("mkdir sub/deep: %v", err)
		}
		if err := os.MkdirAll(filepath.Join(base, "other", "deep"), 0o755); err != nil {
			t.Fatalf("mkdir other/deep: %v", err)
		}
		symlinkTool(t, base, "dir-link", "sub/deep")
		symlinkTool(t, base, "other-link", "other/deep")
		symlinkTool(t, base, "escape-link", "../../outside")

		symlinkTool(t, base, "via-physical-link", "dir-link/../target")
		symlinkTool(t, base, "via-missing-target", "other-link/../target")
		symlinkTool(t, base, "via-missing-seg", "nonexistent/../target")
		symlinkTool(t, base, "via-escape-seg", "escape-link/../target")

		got, err := ToolManifests(context.Background(), root, "tool", []string{
			"via-physical-link",
			"via-missing-target",
			"via-missing-seg",
			"via-escape-seg",
		})
		if err != nil {
			t.Fatalf("ToolManifests error: %v", err)
		}
		assertToolManifests(t, got, []ToolManifest{
			{Name: "tool", Version: "1.0.0", Status: "read"},
			{Name: "target", Version: "1.0.0-physical", Status: "read"},
			{Status: "unreadable"},
			{Status: "unreadable"},
			{Status: "unreadable"},
		})
	})
}

func TestToolManifestMalformedManifest(t *testing.T) {
	base, root := openTestModules(t)
	writeToolPkg(t, base, "tool", "tool", "1.0.0")

	cases := map[string][]byte{
		"bad-json":        []byte(`{"name":"a"`),
		"array-json":      []byte(`[]`),
		"trailing":        []byte(`{"name":"a","version":"1.0.0"} trailing`),
		"dup-key":         []byte(`{"name":"a","name":"b","version":"1.0.0"}`),
		"variant-key":     []byte(`{"name":"a","Name":"b","version":"1.0.0"}`),
		"nonstring-name":  []byte(`{"name":123,"version":"1.0.0"}`),
		"nonstring-ver":   []byte(`{"name":"a","version":123}`),
		"empty-obj":       []byte(`{}`),
		"missing-version": []byte(`{"name":"a"}`),
		"missing-name":    []byte(`{"version":"1.0.0"}`),
		"empty-name":      []byte(`{"name":"","version":"1.0.0"}`),
		"empty-version":   []byte(`{"name":"a","version":""}`),
	}
	keys := make([]string, 0, len(cases)+2)
	for k, raw := range cases {
		writeToolRawManifest(t, base, k, raw)
		keys = append(keys, k)
	}

	// package.json as a directory.
	if err := os.MkdirAll(filepath.Join(base, "dir-manifest", "package.json"), 0o755); err != nil {
		t.Fatalf("mkdir dir-manifest/package.json: %v", err)
	}
	keys = append(keys, "dir-manifest")

	// Oversized package.json (> maxManifestBytes), created sparsely.
	oversizedDir := filepath.Join(base, "oversized")
	if err := os.MkdirAll(oversizedDir, 0o755); err != nil {
		t.Fatalf("mkdir oversized: %v", err)
	}
	f, err := os.Create(filepath.Join(oversizedDir, "package.json"))
	if err != nil {
		t.Fatalf("create oversized package.json: %v", err)
	}
	if err := f.Truncate(maxManifestBytes + 1); err != nil {
		f.Close()
		t.Fatalf("truncate oversized package.json: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close oversized package.json: %v", err)
	}
	keys = append(keys, "oversized")

	got, err := ToolManifests(context.Background(), root, "tool", keys)
	if err != nil {
		t.Fatalf("ToolManifests error: %v", err)
	}
	want := make([]ToolManifest, 1+len(keys))
	want[0] = ToolManifest{Name: "tool", Version: "1.0.0", Status: "read"}
	for i := range keys {
		want[1+i] = ToolManifest{Status: "unreadable"}
	}
	assertToolManifests(t, got, want)
}

func TestToolManifestFIFO(t *testing.T) {
	base, root := openTestModules(t)
	writeToolPkg(t, base, "tool", "tool", "1.0.0")

	fifoPkgDir := filepath.Join(base, "fifo-manifest")
	if err := os.MkdirAll(fifoPkgDir, 0o755); err != nil {
		t.Fatalf("mkdir fifo-manifest: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoPkgDir, "package.json"), 0o600); err != nil {
		t.Fatalf("mkfifo package.json: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(base, "fifo-pkg"), 0o600); err != nil {
		t.Fatalf("mkfifo fifo-pkg: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	got, err := ToolManifests(ctx, root, "tool", []string{"fifo-manifest", "fifo-pkg"})
	if err != nil {
		t.Fatalf("ToolManifests FIFO error: %v", err)
	}
	assertToolManifests(t, got, []ToolManifest{
		{Name: "tool", Version: "1.0.0", Status: "read"},
		{Status: "unreadable"},
		{Status: "unreadable"},
	})
}

func TestToolManifestInvalidInputAndCancellation(t *testing.T) {
	base, root := openTestModules(t)
	writeToolPkg(t, base, "tool", "tool", "1.0.0")

	t.Run("cancellation", func(t *testing.T) {
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		got, err := ToolManifests(canceled, root, "tool", nil)
		if !errors.Is(err, context.Canceled) || got != nil {
			t.Fatalf("canceled ctx: got (%#v, %v), want (nil, context.Canceled)", got, err)
		}

		expired, expCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer expCancel()
		got, err = ToolManifests(expired, root, "tool", nil)
		if !errors.Is(err, context.DeadlineExceeded) || got != nil {
			t.Fatalf("expired ctx: got (%#v, %v), want (nil, context.DeadlineExceeded)", got, err)
		}
	})

	t.Run("nil context nil root and closed root", func(t *testing.T) {
		//lint:ignore SA1012 intentionally testing nil context guard
		if got, err := ToolManifests(nil, root, "tool", nil); err == nil || got != nil {
			t.Fatalf("nil ctx: got (%#v, %v), want error", got, err)
		}
		if got, err := ToolManifests(context.Background(), nil, "tool", nil); err == nil || got != nil {
			t.Fatalf("nil root: got (%#v, %v), want error", got, err)
		}

		closedRoot, err := os.OpenRoot(base)
		if err != nil {
			t.Fatalf("OpenRoot: %v", err)
		}
		if err := closedRoot.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got, err := ToolManifests(context.Background(), closedRoot, "tool", nil); err == nil || got != nil {
			t.Fatalf("closed root: got (%#v, %v), want error", got, err)
		}
	})

	t.Run("invalid package names return generic errors without leaking inputs or paths", func(t *testing.T) {
		badNames := []string{
			"",
			".",
			"..",
			"./tool",
			"../tool",
			"tool/.",
			"tool/..",
			"a/b",
			"/tool",
			"tool/",
			"tool\\sub",
			"tool\x00bad",
			"@scope",
			"@scope/",
			"@scope/.",
			"@scope/..",
			"@./tool",
			"@../tool",
			"@scope/a/b",
			"node_modules",
			"favicon.ico",
			strings.Repeat("a", 215),
		}
		for _, bad := range badNames {
			got, err := ToolManifests(context.Background(), root, bad, nil)
			if err == nil || got != nil {
				t.Fatalf("bad launcher %q: got (%#v, %v), want error", bad, got, err)
			}
			if strings.Contains(err.Error(), base) || (bad != "" && strings.Contains(err.Error(), bad)) {
				t.Fatalf("bad launcher %q error leaked details: %q", bad, err.Error())
			}

			got, err = ToolManifests(context.Background(), root, "tool", []string{bad})
			if err == nil || got != nil {
				t.Fatalf("bad key %q: got (%#v, %v), want error", bad, got, err)
			}
			if strings.Contains(err.Error(), base) || (bad != "" && strings.Contains(err.Error(), bad)) {
				t.Fatalf("bad key %q error leaked details: %q", bad, err.Error())
			}
		}
	})
}
