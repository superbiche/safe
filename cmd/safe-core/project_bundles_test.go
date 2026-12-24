package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// bundleTarball is the tarball of p@1.0.0 with one bundled package in it.
func bundleTarball(t *testing.T, bundled string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, file := range [][2]string{
		{"package/package.json", `{"name":"p","version":"1.0.0"}`},
		{"package/node_modules/c/package.json", bundled},
	} {
		if err := archive.WriteHeader(&tar.Header{Name: file[0], Mode: 0o644, Size: int64(len(file[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(file[1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// bundleLock is a lockfile in which p@1.0.0, whose bytes are raw, bundles c@1.0.0.
func bundleLock(t *testing.T, dir string, raw []byte) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"lockfileVersion": 3, "packages": map[string]any{
		"":                              map[string]any{"name": "root", "version": "1.0.0"},
		"node_modules/p":                map[string]any{"version": "1.0.0", "resolved": "https://registry.npmjs.org/p/-/p-1.0.0.tgz", "integrity": laneIntegrity(string(raw))},
		"node_modules/p/node_modules/c": map[string]any{"version": "1.0.0", "inBundle": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "lock.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The two steps of the reading, and the decision on what they print, as the gate runs them.
func TestProjectBundlesListsReadsAndTheDecisionTakesTheReading(t *testing.T) {
	for _, tc := range []struct {
		name, bundled string
		deliver       bool
		reason, gap   string
		exit          int
		outcome       string
	}{
		{name: "what the lockfile states", bundled: `{"name":"c","version":"1.0.0"}`, deliver: true, outcome: `"class":"","exit":0`},
		{name: "another version", bundled: `{"name":"c","version":"0.9.0"}`, deliver: true, reason: "bundled_identity_mismatch", exit: 102, outcome: `"status":"unbound"`},
		{name: "a tarball that was not fetched", bundled: `{"name":"c","version":"1.0.0"}`, gap: "npm did not fetch its tarball", exit: 102, outcome: `"class":"missing_evidence","exit":102`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			raw := bundleTarball(t, tc.bundled)
			lock := bundleLock(t, dir, raw)
			code, stdout, stderr := runLane("project-bundles", "--list", lock)
			if code != 0 {
				t.Fatalf("list: code = %d, stderr = %s", code, stderr)
			}
			var list struct {
				Covers []struct{ ID, Name, Version string }
			}
			if err := json.Unmarshal([]byte(stdout), &list); err != nil {
				t.Fatal(err)
			}
			if len(list.Covers) != 1 || list.Covers[0].Name != "p" || list.Covers[0].Version != "1.0.0" {
				t.Fatalf("covers = %+v, want p@1.0.0 alone", list.Covers)
			}
			tarballs := filepath.Join(dir, "tarballs")
			place := filepath.Join(tarballs, list.Covers[0].ID)
			if err := os.MkdirAll(place, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.deliver {
				if err := os.WriteFile(filepath.Join(place, "p-1.0.0.tgz"), raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, reading, stderr := runLane("project-bundles", "--tarballs", tarballs, lock)
			if code != 0 {
				t.Fatalf("tarballs: code = %d, stderr = %s", code, stderr)
			}
			var bundles struct {
				Members []struct{ Path, Reason, Gap string }
			}
			if err := json.Unmarshal([]byte(reading), &bundles); err != nil {
				t.Fatal(err)
			}
			if len(bundles.Members) != 1 || bundles.Members[0].Path != "node_modules/p/node_modules/c" ||
				bundles.Members[0].Reason != tc.reason || bundles.Members[0].Gap != tc.gap {
				t.Fatalf("members = %+v, want reason %q and gap %q", bundles.Members, tc.reason, tc.gap)
			}
			document := filepath.Join(dir, "bundles.json")
			if err := os.WriteFile(document, []byte(reading), 0o600); err != nil {
				t.Fatal(err)
			}
			evidence := laneEvidence(t, dir, `{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[
				{"name":"p","version":"1.0.0","coverage":"complete","gap":"","advisories":[]},
				{"name":"c","version":"1.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}`)
			code, stdout, stderr = runLane("project-decide", "--no-baseline", "--evidence", evidence, "--bundles", document, lock)
			_, outcome, _ := strings.Cut(stdout, `"outcome":{`)
			outcome, _, _ = strings.Cut(outcome, "}")
			if code != tc.exit || !strings.Contains(outcome, tc.outcome) {
				t.Fatalf("decide: code = %d, want %d and an outcome with %s, stdout = %s, stderr = %s", code, tc.exit, tc.outcome, stdout, stderr)
			}
		})
	}
}

func TestProjectBundlesRefusesUnusableInput(t *testing.T) {
	dir := t.TempDir()
	lock := bundleLock(t, dir, bundleTarball(t, `{"name":"c","version":"1.0.0"}`))
	for _, args := range [][]string{
		{lock},
		{"--list"},
		{"--list", "--tarballs", dir, lock},
		{"--tarballs", "", lock},
		{"--tarballs", dir, "--tarballs", dir, lock},
		{"--list", "--bundles", lock, lock},
	} {
		if code, stdout, stderr := runLane(append([]string{"project-bundles"}, args...)...); code != 2 || stdout != "" || !strings.Contains(stderr, "usage: safe-core project-bundles") {
			t.Errorf("project-bundles %q: code = %d, stdout = %s, stderr = %s, want the usage and 2", args, code, stdout, stderr)
		}
	}
	if code, stdout, _ := runLane("project-bundles", "--list", filepath.Join(dir, "missing.json")); code != 3 || stdout != "" {
		t.Errorf("a missing lockfile: code = %d, stdout = %s, want 3 and nothing", code, stdout)
	}
	evidence := laneEvidence(t, dir, laneEvidenceDoc)
	malformed := filepath.Join(dir, "malformed.json")
	if err := os.WriteFile(malformed, []byte(`{"schema_version":1,"skipped":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, document := range []string{malformed, filepath.Join(dir, "missing.json")} {
		if code, stdout, _ := runLane("project-decide", "--no-baseline", "--evidence", evidence, "--bundles", document, lock); code != 3 || stdout != "" {
			t.Errorf("project-decide --bundles %s: code = %d, stdout = %s, want 3 and nothing", filepath.Base(document), code, stdout)
		}
	}
}
