package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/gpgstatus"
)

func TestNativeSignerBoundary(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, act := range []string{"add", "remove"} {
		for _, n := range []int{40, 64} {
			_, msg := nativeList(t, 102, "--no-init", "host-allow", "follow-signer", act, strings.Repeat("a", n))
			if !strings.Contains(msg, "interactive operator terminal") || !strings.Contains(msg, strings.Repeat("A", n)) {
				t.Fatal(msg)
			}
		}
		nativeList(t, 1, "host-allow", "follow-signer", act, "deadbeef")
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestSignerEdit(t *testing.T) {
	home, gpg := fixtureGPG(t)
	useRoots(t, home)
	r, _ := loadRoots()
	r.Cache = home + "/cache"
	if err := os.Symlink(home+"/fixture-keys", home+"/.gnupg"); err != nil {
		t.Fatal(err)
	}
	fp := gpgstatus.ExportedPrimary(gpg("--with-colons", "--list-keys"))
	if fp == "" {
		t.Fatal("primary missing")
	}
	t.Setenv("GNUPGHOME", home+"/ignored")
	t.Setenv("PATH", "/missing")
	file := r.Config + "/run/config.json"
	edit := func(act, key string, want int) {
		t.Helper()
		var diag bytes.Buffer
		if rc := editSigner(r, act, key, &diag); rc != want {
			t.Fatalf("%s returned %d: %s", act, rc, diag.String())
		}
	}
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	edit("add", strings.Repeat("1", 40), 1)
	if _, err := os.Stat(file + ".lock"); !os.IsNotExist(err) {
		t.Fatal("unavailable key took the lock")
	}
	edit("add", fp, 0)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 || !strings.Contains(read(), fp) {
		t.Fatal(info, err)
	}
	peer := strings.Repeat("B", 64)
	target := home + "/target"
	initial := `{"url":"<a&b>","n":9007199254740993,"follow":{"auto_export":false,"signers":["` + peer + `","` + fp + `","` + peer + `"]}}`
	if err := os.WriteFile(target, []byte(initial), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file); err != nil {
		t.Fatal(err)
	}
	edit("remove", fp, 0)
	if raw := read(); strings.Count(raw, peer) != 2 || strings.Contains(raw, fp) || !strings.Contains(raw, "<a&b>") || !strings.Contains(raw, "9007199254740993") || !strings.Contains(raw, `"auto_export": false`) {
		t.Fatal(raw)
	}
	if raw, err := os.ReadFile(target); err != nil || string(raw) != initial {
		t.Fatal("symlink target changed")
	}
	edit("add", fp, 0)
	edit("add", fp, 0)
	if raw := read(); strings.Count(raw, peer) != 1 || strings.Count(raw, fp) != 1 {
		t.Fatal(raw)
	}
	before := read()
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, file+".lock"); err != nil {
		t.Fatal(err)
	}
	edit("remove", peer, 1)
	if read() != before {
		t.Fatal("lock link allowed edit")
	}
	if err := os.Remove(file + ".lock"); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", `{"follow":false}`, `{"follow":{"signers":[],"sign\u0065rs":[]}}`, "{}\x00{}"} {
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		edit("remove", peer, 1)
		if read() != raw {
			t.Fatal("invalid configuration overwritten")
		}
	}
}
