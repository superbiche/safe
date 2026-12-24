package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runconfig"
	"github.com/superbiche/safe/internal/runstore"
)

func TestNativeImportBoundary(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	path := t.TempDir() + "/a 'file\\\n"
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	nativeList(t, 1, "host-allow", "import", path)
	for _, bad := range []string{`{"schema":"safe-host-allow-export/1","packages":{},"packages":{}}`, `{} {}`, `{"schema":"safe-host-allow-export/3","packages":{}}`} {
		write(bad)
		nativeList(t, 1, "host-allow", "import", path, "--dry-run")
	}
	write(`{"schema":"safe-host-allow-export/1","packages":{"p":{"version":"1"}}}`)
	_, msg := nativeList(t, 102, "host-allow", "import", path)
	if !strings.Contains(msg, `a \'file\\\x0a'`) || strings.Count(msg, "\n") != 3 {
		t.Fatal(msg)
	}
	nativeList(t, 102, "--no-init", "host-allow", "import", path)
	write(`{"schema":"safe-host-allow-export/2","packages":{"bad":null}}`)
	var stdout, stderr bytes.Buffer
	if rc := nativeRun([]string{"host-allow", "import", "--dry-run", path}, &stdout, &stderr); rc != 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "0 to add, 1 skipped") {
		t.Fatal(rc, stdout.String(), stderr.String())
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestImportHostRows(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	cfg := r.Config + "/run"
	file := cfg + "/host-allow.json"
	ledger := cfg + "/follow-state.json"
	log := r.Data + "/run/audit.log"
	rows, err := runstore.HostImport([]byte(`{"schema":"safe-host-allow-export/2","install_allowances":[{}],"closure_allowances":[{}],"packages":{
 "tail":{"version":"3.1.0","added":"2024-02-29","reason":"old","followed_from":"peer"},
 "Py_Name":{"version":"1!2.0","ecosystem":"py","sha":"sha256-abc"},
 "a":{"version":"1","sha":"private-marker"},
 "bad":false,"conflict":{"version":"2"},"failed":{"version":"1"},"present":{"version":"1"},
 "same":{"version":"1","ecosystem":"bun","block_override":{"advisories":["STUB:1"],"accepted":"2024-02-29"}},
 "wrong":{"version":"1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	fetch := func(_ roots.Roots, eco, name, version string) ([]byte, error) {
		calls = append(calls, eco+":"+name)
		if eco == "python" {
			return []byte(`{"info":{"name":"py-name","version":"1!2.0"},"urls":[{"digests":{"sha256":"abc"}}]}`), nil
		}
		var err error
		if name == "failed" {
			err = os.ErrInvalid
		}
		if name == "wrong" {
			name = "another"
		}
		return []byte(fmt.Sprintf(`{"name":%q,"version":%q,"dist":{"integrity":"sha-STUB"}}`, name, version)), err
	}
	if err := runconfig.Init(cfg, r.Data+"/run"); err != nil {
		t.Fatal(err)
	}
	const original = `{"ext":7,"packages":{"same":{"version":"1"},"present":{"version":"1"},"conflict":{"version":"1"}}}`
	for path, s := range map[string]string{file: original, ledger: "generation"} {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, dry := range []bool{true, false} {
		calls = nil
		var diag bytes.Buffer
		rc := importHostRows(r, rows, dry, false, &diag, fetch)
		if rc != 0 || !strings.Contains(diag.String(), "6 skipped") || strings.Contains(diag.String(), "private-marker") || strings.Join(calls, ",") != "python:Py_Name,npm:a,npm:failed,npm:same,npm:tail,npm:wrong" {
			t.Fatal(rc, calls, diag.String())
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		audit, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		if dry {
			if string(data) != original || len(audit) != 0 {
				t.Fatal(string(data), string(audit))
			}
			continue
		}
		var doc struct {
			Ext      int
			Packages map[string]map[string]any
		}
		if json.Unmarshal(data, &doc) != nil || doc.Ext != 7 || len(doc.Packages) != 5 || doc.Packages["same"]["block_override"] == nil || doc.Packages["Py_Name"]["sha"] != "sha256-abc" || doc.Packages["tail"]["added"] != "2024-02-29" || len(doc.Packages["tail"]) != 4 || doc.Packages["conflict"]["version"] != "1" {
			t.Fatal(string(data))
		}
		if bytes.Count(audit, []byte("HOST_ALLOW_WRITE")) != 3 || !bytes.Contains(audit, []byte("op=import entries=5")) {
			t.Fatal(string(audit))
		}
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(info, err)
		}
	}
	if data, err := os.ReadFile(ledger); err != nil || string(data) != "generation" {
		t.Fatal(string(data), err)
	}
}

// Exercise the registry boundary on the native import path. A complete
// document from a failed transfer must never authorize a pin.
func TestImportRegistryIntegrity(t *testing.T) {
	const good = `{"name":"@org/pkg","version":"1.2.3","dist":{"integrity":"sha512-fixture"}}`
	rows, err := runstore.HostImport([]byte(`{"schema":"safe-host-allow-export/1","packages":{"@org/pkg":{"version":"1.2.3"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, doc string
		err       error
	}{
		{"late failure", good, os.ErrInvalid},
		{"nul", good + "\x00", nil},
		{"wrong name", strings.Replace(good, "pkg", "other", 1), nil},
		{"wrong version", strings.Replace(good, "1.2.3", "1.2.4", 1), nil},
		{"multiple documents", good + good, nil},
		{"duplicate key", strings.Replace(good, `"name"`, `"name":"other","name"`, 1), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			if err := runconfig.Init(r.Config+"/run", r.Data+"/run"); err != nil {
				t.Fatal(err)
			}
			file := r.Config + "/run/host-allow.json"
			before, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			var diag bytes.Buffer
			rc := importHostRows(r, rows, false, false, &diag, func(_ roots.Roots, registry, name, version string) ([]byte, error) {
				calls++
				if registry != "npm" || name != "@org/pkg" || version != "1.2.3" {
					t.Fatal(registry, name, version)
				}
				return []byte(tc.doc), tc.err
			})
			after, err := os.ReadFile(file)
			if err != nil || rc != 0 || calls != 1 || !bytes.Equal(before, after) || !strings.Contains(diag.String(), "could not verify") {
				t.Fatal(err, rc, calls, diag.String())
			}
		})
	}
}

func TestImportChangesDuringLookup(t *testing.T) {
	const empty = `{"packages":{}}`
	const peer = `{"packages":{"peer":{"version":"2"}}}`
	const raced = `{"packages":{"@org/a":{"version":"2"}}}`
	const broken = `{"follow":{"signers":["typo"]}}`
	const signer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	rows, err := runstore.HostImport([]byte(`{"schema":"safe-host-allow-export/1","packages":{"@org/a":{"version":"1"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		rc, calls int
		message   string
	}{
		{"peer", 0, 1, "1 added"}, {"raced", 0, 1, "CONFLICT"}, {"signers", 0, 0, "private"}, {"private", 0, 0, "private"}, {"policy", 0, 1, "private"}, {"invalid", 1, 0, "cannot review"}, {"lock", 1, 1, "cannot update"}, {"log", 1, 1, "changed locally"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			cfg := r.Config + "/run"
			file := cfg + "/host-allow.json"
			if err := os.MkdirAll(cfg, 0700); err != nil {
				t.Fatal(err)
			}
			write := func(path, s string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			want := empty
			switch tc.name {
			case "invalid":
				want = "{"
			case "private":
				write(cfg+"/config.json", `{"follow":{"signers":["`+signer+`"]}}`)
				write(cfg+"/private-follow-state.json", `{"origins":{"peer":{"accepted":"2026-10-10T10:00:00Z","signer":"`+signer+`","registries":{"p":{"ecosystem":"npm","origin":"https://other.example.test/npm","namespace":["@org/*"]}}}}}`)
			case "signers":
				write(cfg+"/config.json", broken)
			case "lock":
				if err := os.Symlink(file, file+".lock"); err != nil {
					t.Fatal(err)
				}
			case "log":
				if err := os.MkdirAll(r.Data+"/run/audit.log", 0700); err != nil {
					t.Fatal(err)
				}
			}
			write(file, want)
			var diag bytes.Buffer
			calls := 0
			rc := importHostRows(r, rows, false, false, &diag, func(_ roots.Roots, eco, name, version string) ([]byte, error) {
				calls++
				switch tc.name {
				case "peer":
					write(file, peer)
				case "raced":
					want = raced
					write(file, want)
				case "policy":
					write(cfg+"/config.json", broken)
				}
				return []byte(`{"name":"@org/a","version":"1","dist":{"integrity":"sha-ok"}}`), nil
			})
			if rc != tc.rc || calls != tc.calls || !strings.Contains(diag.String(), tc.message) {
				t.Fatal(rc, calls, diag.String())
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "peer" || tc.name == "log" {
				if !bytes.Contains(raw, []byte("sha-ok")) || tc.name == "peer" && !bytes.Contains(raw, []byte("peer")) {
					t.Fatal(string(raw))
				}
			} else if string(raw) != want {
				t.Fatal(string(raw))
			}
		})
	}
}
