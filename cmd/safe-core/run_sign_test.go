package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/runstore"
)

// Keep socket paths short even in a nested suite scratch root. These keys
// have no passphrase, no external identity and never leave the fixture.
func fixtureGPG(t *testing.T) (string, func(...string) string) {
	t.Helper()
	home, err := os.MkdirTemp("", "pg-")
	if err != nil {
		t.Fatal(err)
	}
	// GnuPG shares its default agent socket across HOME overrides.
	// Always use a non-default directory, including for agent shutdown.
	dir := home + "/fixture-keys"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	socket := func(flags ...string) string {
		cmd := exec.Command("/usr/bin/gpgconf", append(flags, "--list-dirs", "agent-socket")...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil || len(out) == 0 {
			t.Fatal("cannot determine GPG socket")
		}
		return string(out)
	}
	if socket("--homedir", dir) == socket() {
		t.Fatal("shared GPG agent")
	}
	t.Cleanup(func() {
		gpgconf(dir, home, "--kill", "all")
		os.RemoveAll(home)
	})
	gpg := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("/usr/bin/gpg", append([]string{"--no-options", "--homedir", dir, "--batch"}, args...)...)
		cmd.Env = env
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("fixture gpg %s: %v", args[0], err)
		}
		return string(out)
	}
	gpg("--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key", "Fixture <signer@example.invalid>", "ed25519", "sign", "0")
	return home, gpg
}

func gpgconf(keys, home string, args ...string) ([]byte, error) {
	cmd := exec.Command("/usr/bin/gpgconf", append([]string{"--homedir", keys}, args...)...)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd.CombinedOutput()
}

func TestNativeHostSignBoundary(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	nativeList(t, 102, "host-allow", "export", "--sign")
	nativeList(t, 102, "--no-init", "host-allow", "export", "--out", home+"/new", "--json", "--sign")
	if files, err := os.ReadDir(home); err != nil || len(files) != 0 {
		t.Fatal(files, err)
	}
}

func TestHostGPG(t *testing.T) {
	home, gpg := fixtureGPG(t)
	useRoots(t, home)
	r, _ := loadRoots()
	t.Setenv("GNUPGHOME", home+"/decoy")
	t.Setenv("PATH", "/missing")
	fp := gpgstatus.ExportedPrimary(gpg("--with-colons", "--list-keys"))
	if fp == "" {
		t.Fatal("missing primary")
	}
	cfg := r.Config + "/run"
	if err := os.MkdirAll(cfg, 0700); err != nil {
		t.Fatal(err)
	}
	writeKey := func(key string) {
		if err := os.WriteFile(cfg+"/config.json", []byte(`{"follow":{"signing_key":"`+key+`"}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	out := home + "/signed exports"
	dest := out + "/host-allow.origin.json"
	var diag bytes.Buffer
	writeKey(fp)
	if rc := signLocalExport(r, out, "origin", home+"/fixture-keys", &diag); rc != 0 {
		t.Fatal(diag.String())
	}
	if got := gpgstatus.VerifiedPrimary(gpg("--status-fd", "1", "--verify", dest+".asc", dest), false); got != fp {
		t.Fatal(got)
	}
	read := func(p string) []byte {
		data, err := os.ReadFile(p)
		info, statErr := os.Stat(p)
		if err != nil || statErr != nil || info.Mode().Perm() != 0600 {
			t.Fatal(err, statErr)
		}
		return data
	}
	doc, sig := read(dest), read(dest+".asc")
	if _, err := runstore.ReadStatement(doc, "origin"); err != nil {
		t.Fatal(err)
	}
	writeKey("absent@example.invalid")
	if signLocalExport(r, out, "origin", home+"/fixture-keys", &diag) != 1 || !bytes.Equal(doc, read(dest)) || !bytes.Equal(sig, read(dest+".asc")) || strings.Contains(diag.String(), "absent@example.invalid") {
		t.Fatal(diag.String())
	}
	if _, err := os.Stat(home + "/decoy"); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
