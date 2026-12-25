package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/gpgstatus"
	"github.com/superbiche/safe/internal/roots"
)

func TestNativeFollow(t *testing.T) {
	home, gpg := fixtureGPG(t)
	useRoots(t, home)
	r, _ := loadRoots()
	r.Cache = home + "/cache"
	loadRoots = func() (roots.Roots, error) { return r, nil }
	if err := os.Symlink(home+"/fixture-keys", home+"/.gnupg"); err != nil {
		t.Fatal(err)
	}
	fp := gpgstatus.ExportedPrimary(gpg("--with-colons", "--list-keys"))
	if fp == "" {
		t.Fatal("missing primary")
	}
	t.Setenv("GNUPGHOME", home+"/decoy")
	t.Setenv("PATH", "/missing")
	cfg := r.Config + "/run"
	dir := home + "/Sync/state/safe"
	for _, d := range []string{cfg, dir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, doc string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	signed := func(path, doc string) {
		write(path, doc)
		gpg("--armor", "--detach-sign", "--yes", "--output", path+".asc", "--", path)
	}
	read := func(p string) string {
		t.Helper()
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	family := "host-allow"
	follow := func(want int, expect string, flags ...string) {
		t.Helper()
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := startRunner("safe-run", nil, append([]string{"--no-init", family, "follow"}, flags...), in, &out, &diag)
		if rc != want || out.Len() != 0 || in.Len() != 6 || !strings.Contains(diag.String(), expect) {
			t.Fatalf("rc=%d out=%q diag=%q", rc, out.String(), diag.String())
		}
		if entries, err := os.ReadDir(r.Cache + "/tmp"); err == nil && len(entries) != 0 {
			t.Fatal("keyring residue")
		}
	}
	follow(0, "nothing to do")
	hostDoc := dir + "/host-allow.peer.json"
	const doc = `{"schema":"safe-host-allow-export/2","host":"peer","exported_at":"2026-12-12T10:00:00Z","packages":{},"install_allowances":[{"name":"tool","version":"1.0.0","ecosystem":"npm","verdict":"GO"}]}`
	signed(hostDoc, doc)
	signed(dir+"/private-registries.peer.json", `{"schema":"safe-private-registries-export/2","host":"peer","exported_at":"2026-12-12T10:00:00Z","registries":{"corp":{"ecosystem":"npm","origin":"https://corp.example.test/npm","namespace":["@corp/*"]}}}`)
	follow(1, "signature skips")
	write(cfg+"/config.json", `{"follow":{"signers":["typo"]}}`)
	follow(1, "signature skips")
	write(cfg+"/config.json", `{"follow":{"signers":["`+fp+`"]}}`)
	follow(0, "would follow private registries", "--from", dir, "--dry-run")
	if files, err := os.ReadDir(cfg); err != nil || len(files) != 1 {
		t.Fatal("preview or refusal changed stores", files, err)
	}
	var rejected bytes.Buffer
	privateDoc := []byte(read(dir + "/private-registries.peer.json"))
	event := followPrivate(r, privateDoc, "peer", fp, func(string) bool { return false }, true, false, &rejected)
	if event != "failed" || !strings.Contains(rejected.String(), "signer no longer pinned") {
		t.Fatal(event, rejected.String())
	}
	family = "private-registry"
	follow(0, "would follow private registries", "--dry-run", "--from", dir)
	if files, err := os.ReadDir(cfg); err != nil || len(files) != 1 {
		t.Fatal("private preview wrote files", files)
	}
	follow(0, "followed private registries")
	for _, name := range []string{"host-allow.json", "host-allow.json.lock", "follow-state.json"} {
		if _, err := os.Stat(cfg + "/" + name); !os.IsNotExist(err) {
			t.Fatal("private follow touched " + name)
		}
	}
	follow(0, "already at the current generation")
	family = "host-allow"
	follow(0, "already at the current generation")
	state, private := cfg+"/follow-state.json", cfg+"/private-follow-state.json"
	a, b := read(state), read(private)
	if !strings.Contains(a, "npm:tool@1.0.0") || !strings.Contains(a, fp) || !strings.Contains(b, "@corp/*") || !strings.Contains(b, fp) {
		t.Fatal(a, b)
	}
	follow(0, "already at the current generation")
	write(hostDoc, doc+" ")
	follow(1, "signature skips")
	signed(hostDoc, doc+" ")
	follow(1, "different signed statement")
	signed(hostDoc, strings.Replace(doc, "12-12", "12-11", 1))
	follow(1, "older statement")
	write(cfg+"/config.json", `{"follow":{"signers":[]}}`)
	follow(1, "signature skips")
	if read(state) != a || read(private) != b {
		t.Fatal("changed accepted state")
	}
}
