package reuse

import (
	"strings"
	"testing"
)

func TestCheckComposerTargets(t *testing.T) {
	const pkg = `{"name":"acme/lib","version":"1.0","dist":{"type":"zip","reference":"abc","url":"https://example.org/a.zip"}}`
	const local = `{"name":"local/other","dist":null,"extra":{"A":true,"a":false}}`
	const locked = `{"packages":[` + pkg + `],"packages-dev":[` + local + `]}`
	const item = `{"install-path":"../acme/lib","installation-source":"dist",`
	record := `{"packages":[` + local + `,` + item + pkg[1:] + `]}`
	check := func(lock, installed string, name string) bool {
		gaps, err := ComposerInstallGaps([]byte(lock), []byte(installed), map[string]string{name: "1.0"})
		return err == nil && len(gaps) == 0
	}
	other := strings.Replace(record, `"installation-source":"dist"`, `"installation-source":"source"`, 1)
	if gaps, err := ComposerInstallGaps([]byte(locked), []byte(other), map[string]string{"acme/lib": "1.0"}); err != nil || gaps["acme/lib"] != "unmeasured_source_install" {
		t.Fatal("source checkout must be identified separately", err)
	}
	if !check(locked, record, "acme/lib") ||
		!check(strings.ReplaceAll(locked, "acme/lib", "composer/lib"), strings.ReplaceAll(strings.ReplaceAll(record, "../acme/lib", "./lib"), "acme/lib", "composer/lib"), "composer/lib") {
		t.Fatal("valid targets rejected")
	}
	for _, edit := range [][2]string{
		{"acme/lib", "missing/lib"}, {"../acme/lib", "../local/../acme/lib"},
		{`"installation-source":"dist"`, `"installation-source":"source"`},
		{`"version"`, `"Version"`}, {`"1.0"`, `"1.1"`},
		{"abc", "other"}, {"a.zip", "b.zip"}, {`"type"`, `"type":"zip","TYPE"`},
		{local, pkg}, {local, strings.ReplaceAll(pkg, "acme/lib", "Acme/Lib")}, {local, `null`},
	} {
		if check(locked, strings.Replace(record, edit[0], edit[1], 1), "acme/lib") {
			t.Fatal("accepted", edit)
		}
	}
	if check(locked, record, "unknown/lib") || check(locked, record, "local/other") || check(locked, record+`{}`, "acme/lib") {
		t.Fatal("unobserved or ambiguous target")
	}
}
