package discovery

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	base := t.TempDir()
	for name, text := range files {
		path := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

func relatives(t *testing.T, base string, paths []string) []string {
	t.Helper()
	var out []string
	for _, path := range paths {
		rel, err := filepath.Rel(base, path)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rel)
	}
	slices.Sort(out)
	return out
}

const pnpmWorkspace = "# what pnpm installs\npackages:\n  - 'apps/*'\n  - evals\n  - \"infra/**\"\n  - 'sites/**/app'\n  - '!infra/old'\n\nonlyBuiltDependencies:\n  - esbuild\n"

func TestAnInstallDoesNotReachAVendoredRepository(t *testing.T) {
	files := map[string]string{
		"pnpm-workspace.yaml": pnpmWorkspace, "package.json": "{}", "pnpm-lock.yaml": "",
		"apps/web/package.json": "{}", "apps/web/package-lock.json": "{}",
		"infra/a/b/package.json": "{}", "infra/a/b/yarn.lock": "",
		"sites/fr/shop/app/yarn.lock":           "",
		"sites/fr/old/yarn.lock":                "",
		"tools/bare/package.json":               "{}",
		".repos/effect/package.json":            "{}",
		".repos/effect/pnpm-lock.yaml":          "",
		".repos/effect/packages/x/package.json": "{}",
		".repos/mixed/package-lock.json":        "{}",
		".repos/mixed/Cargo.lock":               "",
		"infra/old/bun.lock":                    "",
	}
	base := tree(t, files)
	inv, err := Discover(base, Options{Home: "/nowhere"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := relatives(t, base, inv.OutsideWorkspace(base)), []string{".repos/effect", ".repos/mixed", "infra/old", "sites/fr/old"}; !slices.Equal(got, want) {
		t.Errorf("outside = %q, want %q", got, want)
	}
	if got, want := relatives(t, base, inv.Lockfiles), []string{".repos/mixed/Cargo.lock", "apps/web/package-lock.json", "infra/a/b/yarn.lock", "pnpm-lock.yaml", "sites/fr/shop/app/yarn.lock"}; !slices.Equal(got, want) {
		t.Errorf("lockfiles = %q, want %q", got, want)
	}
	if got, want := relatives(t, base, inv.Roots), []string{".", ".repos/mixed", "apps/web", "infra/a/b", "sites/fr/shop/app", "tools/bare"}; !slices.Equal(got, want) {
		t.Errorf("roots = %q, want %q", got, want)
	}
	if !inv.Outside(filepath.Join(base, ".repos/mixed")) || inv.Outside(filepath.Join(base, "apps/web")) || inv.Outside(base) {
		t.Error("a root is on the wrong side of the workspace")
	}
}

func TestOnlyADeclaredWorkspaceLimitsTheScan(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"no workspace":          {"package.json": "{}", "package-lock.json": "{}"},
		"settings of pnpm only": {"pnpm-workspace.yaml": "onlyBuiltDependencies:\n  - esbuild\n"},
		"a list on one line":    {"pnpm-workspace.yaml": "packages: ['apps/*']\n"},
		"a pattern not read":    {"pnpm-workspace.yaml": "packages:\n  - &a 'apps/*'\n"},
		"braces":                {"package.json": `{"workspaces":["{apps,site}"]}`},
		"workspaces not a list": {"package.json": `{"workspaces":true}`},
	} {
		files["site/package-lock.json"] = "{}"
		base := tree(t, files)
		inv, err := Discover(base, Options{Home: "/nowhere"})
		if err != nil {
			t.Fatal(err)
		}
		if got := inv.OutsideWorkspace(base); got != nil {
			t.Errorf("%s: left out %q", name, got)
		}
	}
	for name, manifest := range map[string]string{
		"npm":  `{"workspaces":["packages/*"]}`,
		"Yarn": `{"workspaces":{"packages":["./packages/*/"]}}`,
	} {
		base := tree(t, map[string]string{"package.json": manifest, "packages/a/yarn.lock": "", "site/yarn.lock": ""})
		inv, err := Discover(base, Options{Home: "/nowhere"})
		if err != nil {
			t.Fatal(err)
		}
		if got := relatives(t, base, inv.OutsideWorkspace(base)); !slices.Equal(got, []string{"site"}) {
			t.Errorf("%s: left out %q", name, got)
		}
	}
}
