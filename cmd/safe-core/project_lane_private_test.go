package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/roots"
)

func stubConfigRoot(t *testing.T, configDir string) {
	t.Helper()
	prev := loadRoots
	loadRoots = func() (roots.Roots, error) {
		return roots.Roots{Home: filepath.Dir(configDir), Config: configDir, Source: "record"}, nil
	}
	t.Cleanup(func() { loadRoots = prev })
}

func seedPrivatePolicy(t *testing.T, configDir string, regs map[string]privtrust.Registry) {
	t.Helper()
	runDir := filepath.Join(configDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s := privtrust.StoresForConfigRoot(configDir)
	for id, r := range regs {
		if _, err := privtrust.AddRegistry(s, id, r); err != nil {
			t.Fatalf("AddRegistry(%s): %v", id, err)
		}
	}
}

func TestProjectLaneCLIPrivateOriginsFromRootsRecord(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "config")
	stubConfigRoot(t, cfgDir)
	seedPrivatePolicy(t, cfgDir, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example/npm", Namespace: []string{"@corp/*"}},
	})

	// Lockfile with one public package and one trusted private package.
	lockDir := filepath.Join(base, "proj")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockRaw, _ := json.Marshal(map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]any{
			"": map[string]any{"name": "app", "version": "1.0.0"},
			"node_modules/pub": map[string]any{
				"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": laneIntegrity("pub"),
			},
			"node_modules/@corp/lib": map[string]any{
				"version": "2.0.0", "resolved": "https://npm.corp.example/npm/@corp/lib/-/lib-2.0.0.tgz", "integrity": laneIntegrity("corp-lib"),
			},
		},
	})
	lock := filepath.Join(lockDir, "package-lock.json")
	if err := os.WriteFile(lock, lockRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	npmrc := filepath.Join(lockDir, ".npmrc")
	if err := os.WriteFile(npmrc, []byte("@corp:registry=https://npm.corp.example/npm/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	regsOK := filepath.Join(lockDir, "regs-ok.json")
	if err := os.WriteFile(regsOK, []byte(`{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"@corp:registry":"https://npm.corp.example/npm/"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	regsUnmapped := filepath.Join(lockDir, "regs-unmapped.json")
	if err := os.WriteFile(regsUnmapped, []byte(`{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. project-admit: without --private-origins, existing behavior refuses private .npmrc.
	code, stdout, stderr := runLane("project-admit", "--npmrc", npmrc)
	if code != 0 || !strings.Contains(stdout, `"ok":false`) {
		t.Fatalf("without --private-origins: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// With --private-origins + --registries mapped -> ok, private_namespaces populated.
	code, stdout, stderr = runLane("project-admit", "--private-origins", "--npmrc", npmrc, "--registries", regsOK)
	if code != 0 || !strings.Contains(stdout, `"ok":true`) || !strings.Contains(stdout, `"@corp/*"`) {
		t.Fatalf("admit --private-origins ok: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// Ruling a43: unmapped scope -> refusal with exit 104.
	code, stdout, stderr = runLane("project-admit", "--private-origins", "--registries", regsUnmapped)
	if code != 0 || !strings.Contains(stdout, `"ok":false`) || !strings.Contains(stdout, `"exit":104`) {
		t.Fatalf("admit unmapped scope: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	// Malformed --registries -> exit 3 (probe failed, never "nothing mapped").
	badRegs := filepath.Join(lockDir, "regs-bad.json")
	_ = os.WriteFile(badRegs, []byte(`{"schema_version":99}`), 0o600)
	if code, _, _ := runLane("project-admit", "--private-origins", "--registries", badRegs); code != 3 {
		t.Fatalf("malformed --registries: code=%d, want 3", code)
	}

	// 2. project-graph --private-origins: bound, private artifact has public_evidence:false.
	code, stdout, stderr = runLane("project-graph", "--private-origins", lock)
	if code != 0 || !strings.Contains(stdout, `"bound":true`) || !strings.Contains(stdout, `"private_lane":"private"`) {
		t.Fatalf("project-graph --private-origins: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// 3. project-diff --private-origins: private artifact excluded from evidence_request AND cooldown_request.
	code, stdout, stderr = runLane("project-diff", "--private-origins", "--no-baseline", lock)
	if code != 0 || strings.Contains(stdout, `"@corp/lib"`) && (strings.Contains(stdout, `"evidence_request":[{"name":"@corp`) || strings.Contains(stdout, `"cooldown_request":[{"name":"@corp`)) {
		t.Fatalf("project-diff leaked private name: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	var diffOut struct {
		EvidenceRequest []struct{ Name, Version string } `json:"evidence_request"`
		CooldownRequest []struct{ Name, Version string } `json:"cooldown_request"`
	}
	if err := json.Unmarshal([]byte(stdout), &diffOut); err != nil {
		t.Fatal(err)
	}
	if len(diffOut.EvidenceRequest) != 1 || diffOut.EvidenceRequest[0].Name != "pub" ||
		len(diffOut.CooldownRequest) != 1 || diffOut.CooldownRequest[0].Name != "pub" {
		t.Fatalf("diff requests = %+v, want only pub", diffOut)
	}

	// 4. project-decide --private-origins: trusted exits 0 with private_artifacts; public namesake exits 104.
	ev := laneEvidence(t, lockDir, `{"schema_version":1,"policy":{"block_severities":["critical"]},"identities":[{"name":"pub","version":"1.0.0","coverage":"complete","gap":"","advisories":[]}],"blocklist":[]}`)
	code, stdout, stderr = runLane("project-decide", "--private-origins", "--no-baseline", "--evidence", ev, lock)
	if code != 0 || !strings.Contains(stdout, `"private_artifacts":[`) || !strings.Contains(stdout, `"@corp/lib"`) {
		t.Fatalf("decide trusted: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	namesakeRaw, _ := json.Marshal(map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]any{
			"": map[string]any{"name": "app", "version": "1.0.0"},
			"node_modules/@corp/lib": map[string]any{
				"version": "2.0.0", "resolved": "https://registry.npmjs.org/@corp/lib/-/lib-2.0.0.tgz", "integrity": laneIntegrity("namesake"),
			},
		},
	})
	namesakeLock := filepath.Join(lockDir, "namesake.json")
	_ = os.WriteFile(namesakeLock, namesakeRaw, 0o600)
	code, stdout, stderr = runLane("project-decide", "--private-origins", "--no-baseline", "--evidence", ev, namesakeLock)
	if code != 104 || !strings.Contains(stdout, `"signal":"private_origin"`) {
		t.Fatalf("decide namesake: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}

func TestProjectLaneCLIMalformedPrivateStoresExit100(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "config")
	runDir := filepath.Join(cfgDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stubConfigRoot(t, cfgDir)

	lock := laneLock(t, base, "lock.json", nil, "p", "1.0.0")
	ev := laneEvidence(t, base, laneEvidenceDoc)

	// Malformed private-registries.json -> exit 100 with repair line on ALL four commands (never "nothing registered").
	if err := os.WriteFile(filepath.Join(runDir, "private-registries.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"admit":  {"project-admit", "--private-origins"},
		"graph":  {"project-graph", "--private-origins", lock},
		"diff":   {"project-diff", "--private-origins", "--no-baseline", lock},
		"decide": {"project-decide", "--private-origins", "--no-baseline", "--evidence", ev, lock},
	} {
		t.Run("malformed-policy/"+name, func(t *testing.T) {
			code, stdout, stderr := runLane(args...)
			if code != 100 || stdout != "" || !strings.Contains(stderr, "repair") {
				t.Fatalf("%s: code=%d stdout=%q stderr=%q (want 100 + repair)", name, code, stdout, stderr)
			}
		})
	}

	// Remove malformed policy; write malformed follow state -> exit 100.
	_ = os.Remove(filepath.Join(runDir, "private-registries.json"))
	if err := os.WriteFile(filepath.Join(runDir, "private-follow-state.json"), []byte(`{"origins":{"bad!host":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runLane("project-graph", "--private-origins", lock)
	if code != 100 || stdout != "" || !strings.Contains(stderr, "repair") {
		t.Fatalf("malformed follow state: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	// Valid follow state + malformed follow.signers (string instead of array) -> exit 100 naming follow.signers.
	_ = os.Remove(filepath.Join(runDir, "private-follow-state.json"))
	if err := os.WriteFile(filepath.Join(runDir, "config.json"), []byte(`{"install":{"project_lane":true},"follow":{"signers":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	filterDir := filepath.Join(base, "filter-out")
	for name, args := range map[string][]string{
		"admit":  {"project-admit", "--private-origins"},
		"graph":  {"project-graph", "--private-origins", lock},
		"diff":   {"project-diff", "--private-origins", "--no-baseline", lock},
		"decide": {"project-decide", "--private-origins", "--no-baseline", "--evidence", ev, lock},
		"filter": {"project-filter-lockfile", "--private-origins", "--lock", lock, "--out-dir", filterDir},
	} {
		t.Run("malformed-signers/"+name, func(t *testing.T) {
			code, stdout, stderr := runLane(args...)
			if code != 100 || stdout != "" || !strings.Contains(stderr, "follow.signers") || !strings.Contains(stderr, "list of fingerprints") {
				t.Fatalf("%s: code=%d stdout=%q stderr=%q (want 100 + follow.signers repair)", name, code, stdout, stderr)
			}
		})
	}
	_ = os.Remove(filepath.Join(runDir, "config.json"))

	// Unusable roots record -> exit 100.
	loadRoots = func() (roots.Roots, error) {
		return roots.Roots{}, errors.New("safe-core: BLOCKED — roots record missing")
	}
	code, stdout, stderr = runLane("project-admit", "--private-origins")
	if code != 100 || stdout != "" || !strings.Contains(stderr, "BLOCKED") {
		t.Fatalf("unusable roots: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestProjectLaneCLIFollowedPrivateOriginRequiresPinnedSigner(t *testing.T) {
	base := t.TempDir()
	cfgDir := filepath.Join(base, "config")
	runDir := filepath.Join(cfgDir, "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stubConfigRoot(t, cfgDir)

	const signer = "1111111111111111111111111111111111111111"
	followRaw, _ := json.Marshal(privtrust.FollowState{
		Origins: map[string]privtrust.FollowedOrigin{
			"rainbow": {
				Accepted: "2026-10-10T00:00:00Z", Signer: signer,
				Registries: map[string]privtrust.Registry{
					"f": {Ecosystem: "npm", Origin: "https://followed.corp.example", Namespace: []string{"@fol/*"}},
				},
			},
		},
	})
	_ = os.WriteFile(filepath.Join(runDir, "private-follow-state.json"), followRaw, 0o600)
	_ = os.WriteFile(filepath.Join(runDir, "config.json"), []byte(`{"follow":{"signers":["`+signer+`"]}}`), 0o600)

	lockRaw, _ := json.Marshal(map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]any{
			"": map[string]any{"name": "app", "version": "1.0.0"},
			"node_modules/@fol/pkg": map[string]any{
				"version": "1.0.0", "resolved": "https://followed.corp.example/@fol/pkg/-/pkg-1.0.0.tgz", "integrity": laneIntegrity("fol"),
			},
		},
	})
	lock := filepath.Join(base, "lock.json")
	_ = os.WriteFile(lock, lockRaw, 0o600)

	// Pinned signer -> bound as trusted private origin.
	code, stdout, stderr := runLane("project-graph", "--private-origins", lock)
	if code != 0 || !strings.Contains(stdout, `"bound":true`) || !strings.Contains(stdout, `"private_lane":"private"`) {
		t.Fatalf("pinned signer: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}

	// Remove signer from config.json -> followed origin withdrawn, lockfile unbound.
	_ = os.WriteFile(filepath.Join(runDir, "config.json"), []byte(`{"follow":{"signers":[]}}`), 0o600)
	code, stdout, stderr = runLane("project-graph", "--private-origins", lock)
	if code != 0 || !strings.Contains(stdout, `"bound":false`) || strings.Contains(stdout, `"private_lane":"private"`) {
		t.Fatalf("unpinned signer: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
}
