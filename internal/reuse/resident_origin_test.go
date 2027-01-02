package reuse

import (
	"strings"
	"testing"
)

func TestObserveComposerRequiresLockedDist(t *testing.T) {
	const dist = `"dist":{"type":"zip","url":"https://example.org/acme/lib.zip","reference":"ab12","shasum":"0123456789abcdef0123456789abcdef01234567"}`
	const lock = `{"packages":[{"name":"acme/lib","version":"1.0.0",` + dist + `}],"packages-dev":[]}`
	const installed = `{"packages":[{"name":"acme/lib","version":"1.0.0","install-path":"../acme/lib","installation-source":"dist",` + dist + `}],"dev":false}`
	for _, profile := range []string{"", Production} {
		for name, edit := range map[string][2]string{
			"matching":               {},
			"same version elsewhere": {"example.org", "elsewhere.example.org"},
			"unrecorded origin":      {"," + dist, ""},
			"missing method":         {`"installation-source":"dist",`, ""},
			"source checkout":        {`"installation-source":"dist"`, `"installation-source":"source"`},
			"different reference":    {"ab12", "ba21"},
			"different checksum":     {"01234567", "76543210"},
			"missing checksum":       {`,"shasum":"0123456789abcdef0123456789abcdef01234567"`, ""},
			"different type":         {`"type":"zip"`, `"type":"file"`},
			"different path":         {"../acme/lib", "."},
			"case collision":         {`"url":`, `"Url":"https://other.example.org","url":`},
		} {
			t.Run(profile+"/"+name, func(t *testing.T) {
				files := map[string]string{
					"composer.lock": lock, "vendor/composer/installed.json": strings.Replace(installed, edit[0], edit[1], 1),
					"vendor/autoload.php": "generated", "vendor/composer/autoload_real.php": "generated", "vendor/acme/lib/file": "actual",
				}
				got, err := ObserveInstallation(t.TempDir(), tree(t, files), "composer", profile, []byte(lock))
				if (err == nil) != (name == "matching") {
					t.Fatalf("got %+v, %v", got, err)
				}
			})
		}
	}
}

func TestComposerInventoryExtensionKeys(t *testing.T) {
	const extra = `"extra":{"laravel":{"aliases":{"PDF":"App","Pdf":"App"}}},`
	const pkg = `"name":"acme/lib","version":"1.0.0"`
	const lock = `{"packages":[{` + pkg + `}],"packages-dev":[]}`
	const installed = `{"packages":[{` + pkg + `,"install-path":"../acme/lib"}],"dev":false}`
	for _, profile := range []string{"", Production} {
		for _, tc := range []struct {
			name, inLock, inRecord string
			valid                  bool
		}{
			{"lock", extra, "", true},
			{"record", "", extra, true},
			{"both", extra, extra, true},
			{"escaped duplicate", extra, `"extra":{"aliases":{"PDF":1,"P\u0044F":2}},`, false},
			{"duplicate in lock", `"extra":{"aliases":{"PDF":1,"PDF":2}},`, extra, false},
			{"two extension fields", extra + `"Extra":{},`, "", false},
			{"ambiguous package", extra, extra + `"Name":"acme/lib",`, false},
			{"nested outside extra", extra + `"metadata":{"extra":{"A":0,"a":1}},`, extra, false},
		} {
			t.Run(profile+"/"+tc.name, func(t *testing.T) {
				raw := strings.Replace(lock, pkg, tc.inLock+pkg, 1)
				dir := tree(t, map[string]string{
					"composer.lock": raw, "vendor/composer/installed.json": strings.Replace(installed, pkg, tc.inRecord+pkg, 1),
					"vendor/autoload.php": "generated", "vendor/composer/autoload_real.php": "generated", "vendor/acme/lib/file": "actual",
				})
				got, err := ObserveInstallation(t.TempDir(), dir, "composer", profile, []byte(raw))
				if (err == nil) != tc.valid || tc.valid && got.Packages != 1 {
					t.Fatalf("got %+v, %v", got, err)
				}
			})
		}
	}
}

func TestFullNPMDoesNotIgnoreContradictoryInstallRecord(t *testing.T) {
	const lock = `{"name":"project","lockfileVersion":3,"packages":{"":{"name":"project","dependencies":{"lib":"1.0.0"}},"node_modules/lib":{"version":"1.0.0","resolved":"https://registry.npmjs.org/lib/-/lib-1.0.0.tgz","integrity":"sha512-example"}}}`
	hidden := record(t, lock, "lib")
	for name, edit := range map[string]string{
		"matching": hidden, "no record": "-", "elsewhere": strings.Replace(hidden, "registry.npmjs.org", "elsewhere.example.org", 1),
		"changed hash": strings.Replace(hidden, "sha512-example", "sha512-other", 1),
		"link":         "->../capture.json",
	} {
		t.Run(name, func(t *testing.T) {
			dir := edits{hiddenNPMLock: edit}.with(t, map[string]string{
				"package-lock.json": lock, "node_modules/lib/package.json": `{"name":"lib","version":"1.0.0"}`, "capture.json": hidden,
			})
			_, _, err := ObserveResident(t.TempDir(), dir, "npm", []byte(lock))
			if (err == nil) != (name == "matching" || name == "no record") {
				t.Fatalf("got %v", err)
			}
		})
	}
}
