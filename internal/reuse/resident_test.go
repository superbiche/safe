package reuse

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComposerRequiresEveryArchiveToHaveMeasuredBytes(t *testing.T) {
	const lock = `{"packages":[{"name":"acme/lib","version":"1.0.0"},{"name":"psr/log","version":"3.0.0"}],"packages-dev":[]}`
	for _, tc := range []struct {
		name, install   string
		empty, link, ok bool
	}{
		{"both installed", `"install-path":"../acme/lib"`, false, false, true},
		{"empty package", `"install-path":"../acme/lib"`, true, false, false},
		{"symlink only", `"install-path":"../acme/lib"`, true, true, false},
		{"listed as metapackage", `"type":"metapackage"`, true, false, false},
		{"same directory used twice", `"install-path":"../psr/log"`, true, false, false},
		{"generated code only", `"install-path":"."`, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := tree(t, map[string]string{
				"composer.lock":                     lock,
				"vendor/composer/installed.json":    `{"packages":[{"name":"acme/lib","version":"1.0.0",` + tc.install + `},{"name":"psr/log","version":"3.0.0","install-path":"../psr/log"}],"dev":true}`,
				"vendor/autoload.php":               "generated",
				"vendor/composer/autoload_real.php": "generated",
				"vendor/psr/log/file":               "other package",
			})
			if err := os.MkdirAll(dir+"/vendor/acme/lib", 0700); err != nil {
				t.Fatal(err)
			}
			if !tc.empty {
				if err := os.WriteFile(dir+"/vendor/acme/lib/file", []byte("actual package"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.link {
				if err := os.Symlink("../../psr/log/file", dir+"/vendor/acme/lib/file"); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := ObserveResident(t.TempDir(), dir, "composer", []byte(lock))
			if (err == nil) != tc.ok {
				t.Fatalf("expected measured=%v, got %v", tc.ok, err)
			}
		})
	}
}

func TestResidentRequiresBytesAndRechecksThem(t *testing.T) {
	for eco, files := range map[string]map[string]string{
		"npm": {
			"package-lock.json":             `{"name":"test","lockfileVersion":3,"packages":{"":{"name":"test","dependencies":{"lib":"1.0.0"}},"node_modules/lib":{"version":"1.0.0","resolved":"https://registry.npmjs.org/lib/-/lib-1.0.0.tgz","integrity":"sha512-example"}}}`,
			"node_modules/lib/package.json": `{"name":"lib","version":"1.0.0"}`,
			"node_modules/lib/file":         "old",
		},
		"composer": {
			"composer.lock":                     `{"packages":[{"name":"acme/lib","version":"1.0.0"}],"packages-dev":[]}`,
			"vendor/composer/installed.json":    `{"packages":[{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib"}],"dev":true}`,
			"vendor/autoload.php":               "project",
			"vendor/composer/autoload_real.php": "project",
			"vendor/acme/lib/file":              "old",
		},
	} {
		t.Run(eco, func(t *testing.T) {
			root, data := tree(t, files), t.TempDir()
			lockName, file, kind := "package-lock.json", "node_modules/lib/file", "node"
			if eco == "composer" {
				lockName, file, kind = "composer.lock", "vendor/acme/lib/file", "composer"
			}
			lock := []byte(files[lockName])
			if _, _, err := ObserveResident(data, t.TempDir(), eco, lock); err == nil {
				t.Fatal("lockfile alone was a baseline")
			}
			if _, _, err := ObserveResident(data, root, eco, []byte("{}")); err == nil {
				t.Fatal("another lockfile was a baseline")
			}
			initial, known, err := ObserveResident(data, root, eco, lock)
			if err != nil || known || initial.Packages != 1 || initial.Files < 2 {
				t.Fatalf("first observation %+v, %v %v", initial, known, err)
			}
			if entries, err := os.ReadDir(data); err != nil || len(entries) != 0 {
				t.Fatal("reading created state")
			}
			path := baselinePath(data+"/install/reuse", root, kind)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := writeJSON(path+".json", baseline{root, initial.LockSHA256, initial.ManifestSHA256, "2026-12-29T13:00:00Z", initial.Files}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path+".manifest", []byte("old\n"), 0600); err != nil {
				t.Fatal(err)
			}
			confirmed, known, err := ObserveResident(data, root, eco, lock)
			if err != nil || !known || confirmed != initial {
				t.Fatal("did not recognize an existing reuse baseline", err)
			}
			if err := os.WriteFile(filepath.Join(root, file), []byte("new"), 0644); err != nil {
				t.Fatal(err)
			}
			changed, known, err := ObserveResident(data, root, eco, lock)
			if err != nil || known || changed == initial {
				t.Fatal("an in-place change went unnoticed", err)
			}
		})
	}
}

// An installation without development packages stays outside the full profile,
// and a full observation says nothing of a profile.
func TestResidentIsUnchangedByTheProductionProfile(t *testing.T) {
	for eco, files := range map[string]map[string]string{"npm": productionModules(t), "composer": productionVendor()} {
		lock := files["package-lock.json"] + files["composer.lock"]
		_, _, err := ObserveResident(t.TempDir(), tree(t, files), eco, []byte(lock))
		want := map[string]string{"npm": "installed_inventory_mismatch", "composer": "incomplete_composer_inventory"}[eco]
		if err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", eco, err, want)
		}
	}
	const lock = `{"packages":[{"name":"acme/lib","version":"1.0.0"}],"packages-dev":[]}`
	root, data := tree(t, map[string]string{
		"composer.lock":                     lock,
		"vendor/composer/installed.json":    `{"packages":[{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib"}],"dev":false}`,
		"vendor/autoload.php":               "generated",
		"vendor/composer/autoload_real.php": "generated",
		"vendor/acme/lib/file":              "lib",
	}), t.TempDir()
	full, _, err := ObserveResident(data, root, "composer", []byte(lock))
	if err != nil {
		t.Fatal(err)
	}
	writeBaseline(t, data, root, "composer", full)
	if again, known, err := ObserveResident(data, root, "composer", []byte(lock)); err != nil || !known || again != full {
		t.Fatalf("full: %+v, known %v, %v", again, known, err)
	}
	production, known, err := ObserveProduction(data, root, "composer", []byte(lock))
	if err != nil || known || production == full {
		t.Fatalf("production: %+v, known %v, %v", production, known, err)
	}
	if raw, err := json.Marshal(full); err != nil || strings.Contains(string(raw), "profile") {
		t.Fatalf("full document %s, %v", raw, err)
	}
	if raw, err := json.Marshal(production); err != nil || !strings.Contains(string(raw), `"profile":"production"`) {
		t.Fatalf("production document %s, %v", raw, err)
	}
}
