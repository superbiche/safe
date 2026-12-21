package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func TestRunRefresh(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	host, err := shortHost()
	if err != nil {
		t.Fatal(err)
	}
	dir := r.Home + "/Sync/state/safe/"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	check := func(family string, warn bool) {
		t.Helper()
		var out, diag bytes.Buffer
		in := strings.NewReader("caller")
		rc := run([]string{"run-refresh", family}, in, &out, &diag)
		if rc != 0 || in.Len() != 6 || out.String() != "run-refresh/1\x00"+family+"\x00handled\x00end\x00" {
			t.Fatal(rc, in.Len(), out.String())
		}
		if warn {
			if !strings.Contains(diag.String(), "no operator terminal") || !strings.Contains(diag.String(), "safe run "+family+" export --sign") || strings.Contains(diag.String(), "republishing") {
				t.Fatal(diag.String())
			}
		} else if diag.Len() != 0 {
			t.Fatal(diag.String())
		}
	}
	for _, args := range [][]string{{}, {"scripts-allow"}, {"host-allow", "--out"}, {"private-registry", "--sign"}} {
		var out, diag bytes.Buffer
		if rc := runRefresh(args, nil, &out, &diag); rc != 2 || out.Len()+diag.Len() != 0 {
			t.Fatal(args, rc)
		}
	}
	check("private-registry", false)
	check("host-allow", false)
	for _, prefix := range []string{"private-registries", "host-allow"} {
		path := dir + prefix + "." + host + ".json"
		if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
			t.Fatal(err)
		}
		check("host-allow", prefix == "host-allow")
		check("private-registry", true)
		if raw, err := os.ReadFile(path); err != nil || string(raw) != "previous" {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal(err, files)
	}
	for _, path := range []string{r.Config + "/run", r.Data + "/run", r.Home + "/.gnupg"} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal(path, err)
		}
	}
}

func TestRefreshBothOrigins(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	host, _ := shortHost()
	dir := r.Home + "/Sync/state/safe/"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"private-registries", "host-allow"} {
		if err := os.WriteFile(dir+prefix+"."+host+".json", nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, family := range []string{"private-registry", "host-allow"} {
		calls := 0
		var diag bytes.Buffer
		sign := func() int { calls++; return 0 }
		refreshExport(r, family, false, &diag, sign)
		if calls != 0 || !strings.Contains(diag.String(), "no operator terminal") {
			t.Fatal(calls, diag.String())
		}
		diag.Reset()
		refreshExport(r, family, true, &diag, sign)
		if calls != 1 || strings.Count(diag.String(), "republishing") != 1 || strings.Contains(diag.String(), runWarning) {
			t.Fatal(calls, diag.String())
		}
	}
}
