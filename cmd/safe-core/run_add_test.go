package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

const advisoryResult = `{"verdict":"BLOCK","package":"@org/pkg","ecosystem":"npm","resolved_versions":["2.0.0"],"block":{"class":"advisory","advisories":["GHSA-1","CVE-2"]}}`

func TestHostAddFlow(t *testing.T) {
	for _, tc := range []struct {
		name, status, answer      string
		code, rc, audits, fetches int
	}{
		{"clean", "removable", "", 0, 0, 1, 1},
		{"decline", "keep", "n\n", 10, 1, 1, 0},
		{"ambiguous", "inconclusive", "", 10, 1, 1, 0},
		{"infra", "infra", "", 10, 0, 1, 1},
		{"missing", "missing", "", 127, 0, 1, 1},
		{"unconfirmed", "unknown", "", 0, 0, 1, 1},
		{"ordinary block", "review-urgent", "y\n", 20, 0, 1, 1},
		{"accept", "review-urgent", "@org/pkg@2.0.0\n", 20, 0, 1, 1},
		{"accept typo", "review-urgent", "@org/pkg@2.0.1\n", 20, 1, 1, 0},
		{"accept partial", "review-urgent", "@org/pkg@2.0.0", 20, 1, 1, 0},
		{"accept nul", "review-urgent", "@org/pkg@2.0.0\x00\n", 20, 1, 1, 0},
		{"accept missing", "missing", "", 127, 1, 1, 0},
		{"accept go", "removable", "", 0, 1, 1, 0},
		{"unknown ecosystem", "", "", 0, 1, 0, 0},
		{"invalid options", "", "", 0, 1, 0, 0},
		{"private", "", "", 0, 1, 0, 0},
		{"bad signers", "", "", 0, 1, 0, 0},
		{"policy changed", "removable", "", 0, 1, 1, 0},
		{"changed at fetch", "removable", "", 0, 1, 1, 1},
		{"other package", "removable", "", 0, 1, 1, 1},
		{"peer", "removable", "", 0, 0, 1, 1},
		{"appeared", "removable", "", 0, 1, 1, 1},
		{"log failure", "removable", "", 0, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			cfg := r.Config + "/run"
			if err := os.MkdirAll(cfg, 0700); err != nil {
				t.Fatal(err)
			}
			file, log, ledger := cfg+"/host-allow.json", r.Data+"/run/audit.log", cfg+"/follow-state.json"
			write := func(path, s string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			expected := `{"packages":{}}`
			write(file, expected)
			write(ledger, "generation")
			badPolicy := func() { write(cfg+"/config.json", `{"follow":{"signers":["typo"]}}`) }
			args := []string{"@Org/pkg@2.0.0", "--ecosystem=bun"}
			if strings.HasPrefix(tc.name, "accept") {
				args = append(args, "--accept-block")
			}
			switch tc.name {
			case "unknown ecosystem":
				args[1] = "--ecosystem=go"
			case "invalid options":
				args = append(args, "--reason", "x")
			case "private":
				write(cfg+"/private-registries.json", `{"registries":{"p":{"ecosystem":"npm","origin":"https://other.example.test/npm","namespace":["@org/*"]}}}`)
			case "bad signers":
				badPolicy()
			case "log failure":
				if err := os.MkdirAll(log, 0700); err != nil {
					t.Fatal(err)
				}
			}
			audits, fetches := 0, 0
			audit := func(_ roots.Roots, spec, eco string, timeout time.Duration) (string, int, []byte) {
				audits++
				if spec != "@org/pkg@2.0.0" || eco != "npm" || timeout != time.Minute {
					t.Fatal(spec, eco, timeout)
				}
				if tc.name == "policy changed" {
					badPolicy()
				}
				return tc.status, tc.code, []byte(advisoryResult)
			}
			fetch := func(_ roots.Roots, eco, name, version string) ([]byte, error) {
				fetches++
				if eco != "npm" || name != "@org/pkg" || version != "2.0.0" {
					t.Fatal(eco, name, version)
				}
				switch tc.name {
				case "changed at fetch":
					badPolicy()
				case "other package":
					name = "wrong"
				case "peer":
					write(file, `{"packages":{"neighbor":{"version":"3.1.0"}}}`)
				case "appeared":
					expected = `{"packages":{"@org/pkg":{"version":"1.0.0"}}}`
					write(file, expected)
				}
				return []byte(`{"name":"` + name + `","version":"2.0.0","dist":{"integrity":"sha512-TEST"}}`), nil
			}
			var prompt, diag bytes.Buffer
			rc := reviewHostGrant(r, "add", args, strings.NewReader(tc.answer), &prompt, &diag, true, time.Minute, audit, fetch)
			if rc != tc.rc || audits != tc.audits || fetches != tc.fetches || strings.Contains(diag.String(), "[y/N]") || strings.Contains(diag.String(), "type @org/pkg") {
				t.Fatal(rc, audits, fetches, prompt.String(), diag.String())
			}
			if tc.name == "unknown ecosystem" && !strings.Contains(diag.String(), "unknown --ecosystem") {
				t.Fatal(diag.String())
			}
			if b, err := os.ReadFile(ledger); err != nil || string(b) != "generation" {
				t.Fatal("ledger", err)
			}
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			store := string(b)
			if rc != 0 && tc.name != "log failure" {
				if store != expected {
					t.Fatal("unexpected write", store)
				}
				if _, err := os.Stat(log); !os.IsNotExist(err) {
					t.Fatal("log", err)
				}
				return
			}
			if !strings.Contains(store, "sha512-TEST") || strings.Contains(store, "reason") || strings.Contains(store, "block_override") != (tc.name == "accept") || tc.name == "peer" && !strings.Contains(store, "neighbor") {
				t.Fatal(store)
			}
			if tc.name == "log failure" {
				if !strings.Contains(diag.String(), "changed locally") {
					t.Fatal(diag.String())
				}
				return
			}
			events, err := os.ReadFile(log)
			if err != nil || strings.Count(string(events), "HOST_ALLOW_WRITE | op=add") != 1 {
				t.Fatal(err, string(events))
			}
			if tc.name == "accept" {
				if !strings.Contains(prompt.String(), "type @org/pkg@2.0.0") || !strings.Contains(string(events), "BLOCK_OVERRIDE_RECORDED | advisories=GHSA-1,CVE-2") {
					t.Fatal(prompt.String(), string(events))
				}
			} else if strings.Contains(string(events), "BLOCK_OVERRIDE_RECORDED") {
				t.Fatal(string(events))
			}
		})
	}
}

func TestRetiredHostIntegrity(t *testing.T) {
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired integrity request")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	const body = `{"name":"private-marker","version":"1.0.0","dist":{"integrity":"sha512-fixture"}}`
	for _, op := range []string{"public", "verify"} {
		in := strings.NewReader(body)
		var out, diag bytes.Buffer
		rc := run([]string{"run-host-integrity", op, "npm", "private-marker", "1.0.0"}, in, &out, &diag)
		if rc != 2 || in.Len() != len(body) || out.Len() != 0 || strings.Contains(diag.String(), "private-marker") {
			t.Fatalf("%s: rc=%d, remaining=%d, stdout=%q, stderr=%q", op, rc, in.Len(), out.String(), diag.String())
		}
	}
}
