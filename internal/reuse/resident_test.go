package reuse

import (
	"os"
	"path/filepath"
	"testing"
)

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
