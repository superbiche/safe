package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
)

func TestHostUpdateFlow(t *testing.T) {
	const pin = `{"packages":{"@org/pkg":{"version":"1.0.0","reason":"old","followed_from":"peer","block_override":{}},"neighbor":{"version":"3.0.0"}}}`
	const metadata = `{"name":"@org/pkg","version":"2.0.0","dist":{"integrity":"sha512-STUB"}}`
	const signer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const broken = `{"follow":{"signers":["typo"]}}`
	for _, tc := range []struct {
		name, input, status       string
		code, audits, fetches, rc int
		message                   string
	}{
		{"clean", "y\n", "removable", 0, 1, 1, 0, "updated"},
		{"cancel", "n\n", "", 0, 0, 0, 1, "aborted"},
		{"captured output", "n\n", "", 0, 0, 0, 1, "aborted"},
		{"short", "y", "", 0, 0, 0, 1, "aborted"},
		{"nul", "y\x00\n", "", 0, 0, 0, 1, "aborted"},
		{"adverse", "y\nn\n", "keep", 10, 1, 0, 1, "anyway?"},
		{"ambiguous", "Y\n", "inconclusive", 10, 1, 0, 1, "unconfirmed WARN"},
		{"block", "y\n", "unknown", 20, 1, 0, 1, "reported BLOCK"},
		{"confirmed", "Y\ny\n", "keep", 10, 1, 1, 0, "flagged"},
		{"infra", "Y\n", "infra", 10, 1, 1, 0, "infrastructure degraded"},
		{"missing", "y\n", "missing", 127, 1, 1, 0, "not found"},
		{"private", "y\n", "", 0, 0, 0, 1, "private-registry trust"},
		{"bad signers", "y\n", "", 0, 0, 0, 1, "private-registry trust"},
		{"changed at audit", "y\n", "removable", 0, 1, 0, 1, "private-registry trust"},
		{"changed at fetch", "y\n", "removable", 0, 1, 1, 1, "private-registry trust"},
		{"different name", "y\n", "removable", 0, 1, 1, 1, "could not verify"},
		{"outage", "y\n", "removable", 0, 1, 1, 1, "retry when the registry is reachable"},
		{"raced pin", "y\n", "removable", 0, 1, 1, 1, "cannot update"},
		{"revoked", "y\n", "removable", 0, 1, 1, 1, "cannot update"},
		{"peer", "y\n", "removable", 0, 1, 1, 0, "updated"},
		{"log failure", "y\n", "removable", 0, 1, 1, 1, "changed locally"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useRoots(t, t.TempDir())
			r, _ := loadRoots()
			cfg := r.Config + "/run"
			file := cfg + "/host-allow.json"
			ledger := cfg + "/follow-state.json"
			log := r.Data + "/run/audit.log"
			write := func(path, s string) {
				t.Helper()
				if err := os.WriteFile(path, []byte(s), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.MkdirAll(cfg, 0700); err != nil {
				t.Fatal(err)
			}
			write(file, pin)
			write(ledger, "generation")
			switch tc.name {
			case "bad signers":
				write(cfg+"/config.json", broken)
			case "private":
				write(cfg+"/config.json", `{"follow":{"signers":["`+signer+`"]}}`)
				write(cfg+"/private-follow-state.json", `{"origins":{"peer":{"accepted":"2026-10-10T10:00:00Z","signer":"`+signer+`","registries":{"p":{"ecosystem":"npm","origin":"https://other.example.test/npm","namespace":["@org/*"]}}}}}`)
			case "log failure":
				if err := os.MkdirAll(log, 0700); err != nil {
					t.Fatal(err)
				}
			}
			audits, fetches := 0, 0
			expected := pin
			audit := func(_ roots.Roots, spec, eco string, timeout time.Duration) (string, int, []byte) {
				audits++
				if spec != "@org/pkg@2.0.0" || eco != "npm" || timeout != 91*time.Second {
					t.Fatal(spec, eco, timeout)
				}
				if tc.name == "changed at audit" {
					write(cfg+"/config.json", broken)
				}
				return tc.status, tc.code, nil
			}
			fetch := func(_ roots.Roots, eco, name, version string) ([]byte, error) {
				fetches++
				if eco != "npm" || name != "@org/pkg" || version != "2.0.0" {
					t.Fatal(eco, name, version)
				}
				switch tc.name {
				case "different name":
					return []byte(strings.Replace(metadata, "pkg", "other", 1)), nil
				case "outage":
					return []byte(metadata), io.ErrUnexpectedEOF
				case "changed at fetch":
					write(cfg+"/config.json", broken)
				case "raced pin":
					expected = strings.Replace(pin, "old", "peer", 1)
					write(file, expected)
				case "revoked":
					expected = `{"packages":{}}`
					write(file, expected)
				case "peer":
					write(file, strings.Replace(pin, "3.0.0", "3.0.1", 1))
				}
				return []byte(metadata), nil
			}
			var prompt, diag bytes.Buffer
			rc := reviewHostGrant(r, "update", []string{"@ORG/pkg@2.0.0"}, strings.NewReader(tc.input), &prompt, &diag, tc.name != "captured output", 91*time.Second, audit, fetch)
			if rc != tc.rc || audits != tc.audits || fetches != tc.fetches || !strings.Contains(diag.String()+prompt.String(), tc.message) || strings.Contains(diag.String(), "[y/N]") || !strings.Contains(prompt.String(), "update @org/pkg from 1.0.0 to 2.0.0?") {
				t.Fatal(rc, audits, fetches, diag.String())
			}
			if b, err := os.ReadFile(ledger); err != nil || string(b) != "generation" {
				t.Fatal("changed ledger")
			}
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			stored := string(b)
			if rc != 0 && tc.name != "log failure" {
				if stored != expected {
					t.Fatal(stored)
				}
				if _, err := os.Stat(log); !os.IsNotExist(err) {
					t.Fatal("logged failed grant")
				}
				return
			}
			if !strings.Contains(stored, "sha512-STUB") || !strings.Contains(stored, "2.0.0") || strings.Contains(stored, "reason") || strings.Contains(stored, "block_override") || strings.Contains(stored, "followed_from") || tc.name == "peer" && !strings.Contains(stored, "3.0.1") {
				t.Fatal(stored)
			}
			if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0600 {
				t.Fatal(info, err)
			}
			if rc == 0 {
				data, err := os.ReadFile(log)
				if err != nil || strings.Count(string(data), "\n") != 1 || !strings.Contains(string(data), " | host-allow | @org/pkg@2.0.0 | TRUST | interactive | HOST_ALLOW_WRITE | op=update entries=2") {
					t.Fatal(err, string(data))
				}
			}
		})
	}
}
