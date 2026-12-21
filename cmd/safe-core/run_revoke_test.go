package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRevokeHost(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	cfg := r.Config + "/run"
	file := cfg + "/host-allow.json"
	ledger := cfg + "/follow-state.json"
	log := r.Data + "/run/audit.log"
	invoke := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := run(append([]string{"run"}, args...), in, &out, &diag)
		if rc != want || out.Len() != 0 || diag.Len() == 0 || in.Len() != 6 {
			t.Fatalf("%v: %d %q %q", args, rc, out.String(), diag.String())
		}
		return diag.String()
	}
	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	invoke(0, "--no-init", "host-allow", "rm", "missing")
	for _, path := range []string{cfg, log} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal(path, err)
		}
	}
	invoke(0, "host-allow", "remove", "missing")
	if !strings.Contains(read(log), "op=remove entries=0") {
		t.Fatal(read(log))
	}
	const generation = `{"origin":{"generation":42}}`
	write(ledger, generation)
	write(file, `{"packages":{"Z":{},"z":{"note":3},"@org/pkg":{}}}`)
	invoke(0, "--no-init", "host-allow", "rm", "Z")
	invoke(0, "--no-init", "host-allow", "remove", "@ORG/PKG")
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if got := read(file); !strings.Contains(got, `"note": 3`) || strings.Contains(got, `"Z"`) || strings.Contains(got, "@org") {
		t.Fatal(got)
	}
	audit := read(log)
	if !strings.Contains(audit, " | host-allow | @org/pkg | TRUST | non-tty | HOST_ALLOW_WRITE | op=remove entries=1\n") || read(ledger) != generation {
		t.Fatal(audit)
	}
	if !strings.Contains(invoke(1, "--no-init", "host-allow", "rm", "bad!"), "invalid package name") {
		t.Fatal("missing diagnostic")
	}
	for _, bad := range []string{`{`, `{"packages":{},"packages":{}}`, `{"packages":{"z":{},"z":{}}}`} {
		write(file, bad)
		invoke(1, "--no-init", "host-allow", "remove", "z")
		if read(file) != bad || read(log) != audit || read(ledger) != generation {
			t.Fatal("modified after failure")
		}
	}
	write(file, `{"packages":{"z":{}}}`)
	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(log, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(r.Config+"/audit", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ledger, r.Config+"/audit/host-allow-digest.json"); err != nil {
		t.Fatal(err)
	}
	diag := invoke(0, "--no-init", "host-allow", "rm", "z")
	if !strings.Contains(diag, "audit log append") || !strings.Contains(diag, "digest is stale") || strings.Contains(read(file), `"z"`) || read(ledger) != generation {
		t.Fatal(diag)
	}
}

func TestRefreshHostExport(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	calls := 0
	sign := func() int { calls++; return 1 }
	var diag bytes.Buffer
	refreshExport(r, "host-allow", true, &diag, sign)
	if diag.Len() != 0 || calls != 0 {
		t.Fatal("new origin")
	}
	dir := r.Home + "/Sync/state/safe"
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	short, _, _ := strings.Cut(host, ".")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/host-allow."+short+".json", []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	refreshExport(r, "host-allow", false, &diag, sign)
	if calls != 0 || !strings.Contains(diag.String(), "no operator terminal") {
		t.Fatal(diag.String())
	}
	diag.Reset()
	refreshExport(r, "host-allow", true, &diag, sign)
	if calls != 1 || !strings.Contains(diag.String(), "host-allow export --sign") {
		t.Fatal(diag.String())
	}
	if err := os.MkdirAll(r.Config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		cfg  string
		warn bool
	}{{`{"follow":{"auto_export":false}}`, false}, {"{", true}} {
		diag.Reset()
		if err := os.WriteFile(r.Config+"/run/config.json", []byte(test.cfg), 0600); err != nil {
			t.Fatal(err)
		}
		refreshExport(r, "host-allow", true, &diag, sign)
		if calls != 1 || (diag.Len() > 0) != test.warn {
			t.Fatal(test, diag.String())
		}
	}
}
