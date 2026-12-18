package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/privtrust"
)

const localPolicy = `{"schema":"safe-private-registries/2","registries":{"corp":{"ecosystem":"npm","origin":"https://corp.example.test/npm/","namespace":["@corp/*"],"owner":"Tools & CI","reason":"omitted-marker"}}}`

func TestNativePrivateExport(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	r, _ := loadRoots()
	t.Setenv("PATH", "/missing")
	for _, flags := range [][]string{{"--sign"}, {"--out", home + "/dest", "--sign"}} {
		nativeList(t, 102, append([]string{"private-registry", "export"}, flags...)...)
	}
	raw, _ := nativeList(t, 0, "private-registry", "export")
	host, _ := shortHost()
	doc, warns, err := privtrust.ParseStatement([]byte(raw), host)
	if err != nil || len(warns) != 0 || len(doc.Registries) != 0 || doc.Registries == nil {
		t.Fatal(raw, err)
	}
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal("cold export seeded files", files, err)
	}
	config := r.Config + "/run"
	if err := os.MkdirAll(config, 0700); err != nil {
		t.Fatal(err)
	}
	policy := config + "/private-registries.json"
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"config.json", "private-follow-state.json", "host-allow.json"} {
		write(config+"/"+name, "omitted-marker")
	}
	write(home+"/.npmrc", "omitted-marker")
	write(policy, localPolicy)
	raw, _ = nativeList(t, 0, "--no-init", "private-registry", "export")
	doc, warns, err = privtrust.ParseStatement([]byte(raw), host)
	if err != nil || len(warns) != 0 || len(doc.Registries) != 1 || doc.Registries["corp"].Owner != "Tools & CI" ||
		strings.Contains(raw, "omitted-marker") || !strings.Contains(raw, "Tools & CI") || !strings.HasSuffix(raw, "}\n") {
		t.Fatal(raw, err)
	}
	refuse := func() {
		t.Helper()
		_, diag := nativeList(t, 1, "private-registry", "export")
		if strings.Contains(diag, "omitted-marker") {
			t.Fatal(diag)
		}
	}
	for _, bad := range []string{"", " ", "null", "{}", `{"schema":"safe-private-registries/2","registries":null}`,
		strings.Replace(localPolicy, "https://", "https://omitted-marker@", 1),
		strings.Replace(localPolicy, "Tools", "\xff", 1), localPolicy + "}",
		strings.Replace(localPolicy, `"corp":`, `"corp":{},"co\u0072p":`, 1)} {
		write(policy, bad)
		refuse()
	}
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(policy, 0600); err != nil {
		t.Fatal(err)
	}
	refuse()
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home+"/missing", policy); err != nil {
		t.Fatal(err)
	}
	refuse()
}

func TestPrivateExportGPG(t *testing.T) {
	home, gpg := fixtureGPG(t)
	useRoots(t, home)
	r, _ := loadRoots()
	t.Setenv("PATH", "/missing")
	t.Setenv("GNUPGHOME", home+"/decoy")
	cfg := r.Config + "/run"
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	key := gpgstatus.ExportedPrimary(gpg("--with-colons", "--list-keys"))
	if key == "" {
		t.Fatal("missing fixture key")
	}
	dir := home + "/signed exports"
	dest := dir + "/private-registries.origin.json"
	log := r.Data + "/run/audit.log"
	policy := cfg + "/private-registries.json"
	write := func(name, raw string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(name)
		info, statErr := os.Stat(name)
		if err != nil || statErr != nil || info.Mode().Perm() != 0600 {
			t.Fatal(name, err, statErr)
		}
		return raw
	}
	sign := func(want int, message string) {
		t.Helper()
		var out, diag bytes.Buffer
		rc := exportPrivatePolicy(r, dir, "origin", home+"/fixture-keys", &out, &diag)
		if rc != want || out.Len() != 0 || !strings.Contains(diag.String(), message) || strings.Contains(diag.String(), "omitted-marker") {
			t.Fatal(rc, out.String(), diag.String())
		}
	}
	verify := func() {
		t.Helper()
		if got := gpgstatus.VerifiedPrimary(gpg("--status-fd", "1", "--verify", dest+".asc", dest), false); got != key {
			t.Fatal(got)
		}
	}
	write(policy, localPolicy)
	write(cfg+"/config.json", `{"follow":{"signing_key":"`+key+`"}}`)
	sign(0, "signed export:")
	verify()
	raw, sig, audit := read(dest), read(dest+".asc"), read(log)
	doc, warnings, err := privtrust.ParseStatement(raw, "origin")
	if err != nil || len(warnings) != 0 || len(doc.Registries) != 1 || bytes.Contains(raw, []byte("omitted-marker")) {
		t.Fatal(doc, warnings, err)
	}
	if bytes.Count(audit, []byte("\n")) != 1 || !strings.Contains(string(audit), " | private-registry | export | TRUST | interactive | PRIVATE_STATEMENT_PUBLISHED | dest="+dest) {
		t.Fatal(string(audit))
	}
	write(policy, "")
	sign(1, "cannot export")
	write(policy, localPolicy)
	write(cfg+"/config.json", `{"follow":{"signing_key":"omitted-marker@example.invalid"}}`)
	sign(1, "could not sign")
	if !bytes.Equal(raw, read(dest)) || !bytes.Equal(sig, read(dest+".asc")) || !bytes.Equal(audit, read(log)) {
		t.Fatal("failure changed the published pair or log")
	}
	write(cfg+"/config.json", "{}")
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(log, 0700); err != nil {
		t.Fatal(err)
	}
	write(policy, `{"schema":"safe-private-registries/2","registries":{}}`)
	sign(1, "already published")
	verify()
	if raw := read(dest); !json.Valid(raw) || !bytes.Contains(raw, []byte(`"registries":{}`)) {
		t.Fatal("failed audit lost publication")
	}
}
