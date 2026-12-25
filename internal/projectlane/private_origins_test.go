package projectlane

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/privtrust"
)

func privView(t *testing.T, regs map[string]privtrust.Registry, followed map[string]privtrust.FollowedOrigin, signers []string) *privtrust.View {
	t.Helper()
	pol := privtrust.Policy{Schema: privtrust.PolicySchema, Registries: map[string]privtrust.Registry{}}
	for id, r := range regs {
		cr, err := privtrust.ValidateRegistry(id, r)
		if err != nil {
			t.Fatalf("registry %s: %v", id, err)
		}
		pol.Registries[id] = cr
	}
	return privtrust.Build(pol, privtrust.FollowState{Origins: followed}, signers)
}

func writeJSON(t *testing.T, dir, name string, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAdmitNpmrcWithPrivate(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp":  {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
		"local": {Ecosystem: "npm", Origin: "http://127.0.0.1:18443/api/packages/org/npm", Namespace: []string{"@loop/*"}},
		"exact": {Ecosystem: "npm", Origin: "https://exact.corp.example/npm", Namespace: []string{"@exact/one"}},
		"c1":    {Ecosystem: "npm", Origin: "https://one.corp.example", Namespace: []string{"@conf/*"}},
	}, map[string]privtrust.FollowedOrigin{
		"peer": {
			Accepted: "2026-10-01T00:00:00Z", Signer: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			Registries: map[string]privtrust.Registry{
				"c2": {Ecosystem: "npm", Origin: "https://two.corp.example", Namespace: []string{"@conf/*"}},
			},
		},
	}, []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})

	okCases := map[string]string{
		"registered origin without trailing slash": "@corp:registry=https://npm.corp.example\n",
		"registered origin with trailing slash":    "@corp:registry=https://npm.corp.example/\n",
		"loopback http with path prefix":           "@loop:registry=http://127.0.0.1:18443/api/packages/org/npm/\n",
		"exact-name scope allowed (choice 4A)":     "@exact:registry=https://exact.corp.example/npm/\n",
		"canonical public registry still allowed":  "registry=https://registry.npmjs.org/\n@other:registry=https://registry.npmjs.org/\n",
		"conflicting scope mapped to one origin":   "@conf:registry=https://one.corp.example/\n",
	}
	for name, content := range okCases {
		t.Run("accept/"+name, func(t *testing.T) {
			if refusals := AdmitNpmrcWithPrivate([]byte(content), view); len(refusals) != 0 {
				t.Fatalf("unexpected refusals: %+v", refusals)
			}
		})
	}

	badCases := map[string]struct {
		content string
		secret  string
	}{
		"default registry to private origin":    {"registry=https://npm.corp.example/\n", ""},
		"unregistered scope to private origin":  {"@other:registry=https://npm.corp.example/\n", ""},
		"cross-wired registered scope":          {"@corp:registry=https://evil.example/\n", ""},
		"conflicting scope to unregistered":     {"@conf:registry=https://evil.example/\n", ""},
		"uppercase scope key":                   {"@CORP:registry=https://npm.corp.example/\n", ""},
		"inline credentials":                    {"@corp:registry=https://u:SUPERSECRET@npm.corp.example/\n", "SUPERSECRET"},
		"query string":                          {"@corp:registry=https://npm.corp.example/?tok=SECRET\n", "SECRET"},
		"fragment":                              {"@corp:registry=https://npm.corp.example/#frag\n", ""},
		"extra subpath":                         {"@corp:registry=https://npm.corp.example/sub/\n", ""},
		"double trailing slash":                 {"@corp:registry=https://npm.corp.example//\n", ""},
		"auth token setting":                    {"//npm.corp.example/:_authToken=SECRET_TOK\n", "SECRET_TOK"},
		"env interpolation":                     {"@corp:registry=${CORP_REG}\n", ""},
		"non-loopback http":                     {"@corp:registry=http://npm.corp.example/\n", ""},
		"private view nil refuses private orig": {"@corp:registry=https://npm.corp.example/\n", ""},
	}
	for name, tc := range badCases {
		t.Run("refuse/"+name, func(t *testing.T) {
			v := view
			if strings.Contains(name, "nil") {
				v = nil
			}
			refusals := AdmitNpmrcWithPrivate([]byte(tc.content), v)
			if len(refusals) == 0 {
				t.Fatalf("expected refusal for %q", tc.content)
			}
			if tc.secret != "" {
				raw, _ := json.Marshal(refusals)
				if strings.Contains(string(raw), tc.secret) {
					t.Fatalf("secret leaked in refusal: %s", raw)
				}
			}
		})
	}
}

func TestReadRegistriesConfigStrict(t *testing.T) {
	good := `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"@corp:registry":"https://npm.corp.example/"}}`
	doc, err := ReadRegistriesConfig([]byte(good))
	if err != nil || doc.Registry != CanonicalRegistry || doc.Scoped["@corp:registry"] != "https://npm.corp.example/" {
		t.Fatalf("got %+v, err=%v", doc, err)
	}
	bad := map[string]string{
		"not json":        `{`,
		"wrong schema":    `{"schema_version":2,"registry":"https://registry.npmjs.org/","scope":"","scoped":{}}`,
		"missing scoped":  `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":""}`,
		"unknown field":   `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{},"extra":1}`,
		"repeated member": `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scope":"","scoped":{}}`,
		"trailing json":   good + ` {}`,
		"bad scoped key":  `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":{"corp":"https://x.example/"}}`,
		"null scoped":     `{"schema_version":1,"registry":"https://registry.npmjs.org/","scope":"","scoped":null}`,
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadRegistriesConfig([]byte(raw)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestAdmitPrivateRegistryRules(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp":  {Ecosystem: "npm", Origin: "https://npm.corp.example/npm", Namespace: []string{"@corp/*"}},
		"exact": {Ecosystem: "npm", Origin: "https://exact.corp.example", Namespace: []string{"@exact/one"}},
	}, nil, nil)

	dir := t.TempDir()
	manifestPublicOnly := writeJSON(t, dir, "pub-only.json", map[string]any{"dependencies": map[string]any{"left-pad": "1.3.0"}})
	manifestPrivate := writeJSON(t, dir, "priv.json", map[string]any{"dependencies": map[string]any{"@corp/lib": "1.0.0", "@exact/one": "1.0.0", "left-pad": "1.3.0"}})
	manifestSibling := writeJSON(t, dir, "sibling.json", map[string]any{"dependencies": map[string]any{"@exact/other": "1.0.0"}})
	manifestMixedCase := writeJSON(t, dir, "mixed.json", map[string]any{"dependencies": map[string]any{"@CORP/lib": "1.0.0"}})

	regBothMapped := writeJSON(t, dir, "reg-ok.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "",
		Scoped: map[string]string{
			"@corp:registry":  "https://npm.corp.example/npm/",
			"@exact:registry": "https://exact.corp.example/",
		},
	})
	regUnmapped := writeJSON(t, dir, "reg-unmapped.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "",
		Scoped: map[string]string{"@exact:registry": "https://exact.corp.example/"},
	})
	regMismapped := writeJSON(t, dir, "reg-mis.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "",
		Scoped: map[string]string{
			"@corp:registry":  "https://evil.example/",
			"@exact:registry": "https://exact.corp.example/",
		},
	})
	regDefaultScopePrivate := writeJSON(t, dir, "reg-defscope.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "@corp",
		Scoped: map[string]string{
			"@corp:registry":  "https://npm.corp.example/npm/",
			"@exact:registry": "https://exact.corp.example/",
		},
	})

	// All mapped + private & public packages -> Ok, PrivateNamespaces populated.
	res, err := Admit(AdmitInput{ManifestFile: manifestPrivate, RegistriesFile: regBothMapped, Private: view})
	if err != nil || !res.Ok || len(res.PrivateNamespaces) != 2 || res.PrivateNamespaces[0] != "@corp/*" || res.PrivateNamespaces[1] != "@exact/one" {
		t.Fatalf("expected ok with private namespaces, got %+v err=%v", res, err)
	}

	// Ruling a43 (choice 1A): unmapped scope blocks (104) even on a public-only project.
	res, err = Admit(AdmitInput{ManifestFile: manifestPublicOnly, RegistriesFile: regUnmapped, Private: view})
	if err != nil || res.Ok || len(res.Refusals) != 1 || res.Refusals[0].Where != "configuration.private_scope" || res.Refusals[0].Exit != ExitBlock {
		t.Fatalf("ruling a43 unmapped on public-only: got %+v err=%v", res, err)
	}

	// Ruling a43: mis-mapped scope blocks (104).
	res, err = Admit(AdmitInput{ManifestFile: manifestPublicOnly, RegistriesFile: regMismapped, Private: view})
	if err != nil || res.Ok || len(res.Refusals) != 1 || res.Refusals[0].Exit != ExitBlock {
		t.Fatalf("ruling a43 mismapped: got %+v err=%v", res, err)
	}

	// Exact-name registration (choice 4A): unregistered sibling in @exact scope refuses as public-on-private-registry.
	res, err = Admit(AdmitInput{ManifestFile: manifestSibling, RegistriesFile: regBothMapped, Private: view})
	if err != nil || res.Ok || len(res.Refusals) != 1 || res.Refusals[0].Where != "configuration.registry" || !strings.Contains(res.Refusals[0].Reason, "@exact/other") {
		t.Fatalf("exact sibling: got %+v err=%v", res, err)
	}

	// Default scope set to private scope causes public package to refuse.
	res, err = Admit(AdmitInput{ManifestFile: manifestPublicOnly, RegistriesFile: regDefaultScopePrivate, Private: view})
	if err != nil || res.Ok || res.Refusals[0].Where != "configuration.registry" {
		t.Fatalf("default scope private: got %+v err=%v", res, err)
	}

	// Mixed-case private name refuses (100) even without a registries file.
	res, err = Admit(AdmitInput{ManifestFile: manifestMixedCase, Private: view})
	if err != nil || res.Ok || len(res.Refusals) != 1 || res.Refusals[0].Where != "configuration.private_name_case" || res.Refusals[0].Exit != ExitPolicy {
		t.Fatalf("mixed case: got %+v err=%v", res, err)
	}

	// Conflicting scope mapped to one of its registered origins passes pre-projection
	// admission (no public leak; Decide raises private_origin_review on any @c/* artifact);
	// unmapped or mapped elsewhere blocks 104 (ruling a43).
	conflictView := privView(t, map[string]privtrust.Registry{
		"a": {Ecosystem: "npm", Origin: "https://a.example", Namespace: []string{"@c/*"}},
	}, map[string]privtrust.FollowedOrigin{
		"peer": {
			Accepted: "2026-10-01T00:00:00Z", Signer: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
			Registries: map[string]privtrust.Registry{
				"b": {Ecosystem: "npm", Origin: "https://b.example", Namespace: []string{"@c/*"}},
			},
		},
	}, []string{"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"})
	regC := writeJSON(t, dir, "reg-c.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "",
		Scoped: map[string]string{"@c:registry": "https://a.example/"},
	})
	res, err = Admit(AdmitInput{ManifestFile: manifestPublicOnly, RegistriesFile: regC, Private: conflictView})
	if err != nil || !res.Ok {
		t.Fatalf("conflict scope mapped to one registered origin should allow projection: got %+v err=%v", res, err)
	}
	regCEvil := writeJSON(t, dir, "reg-c-evil.json", RegistriesConfig{
		SchemaVersion: 1, Registry: CanonicalRegistry, Scope: "",
		Scoped: map[string]string{"@c:registry": "https://evil.example/"},
	})
	res, err = Admit(AdmitInput{ManifestFile: manifestPublicOnly, RegistriesFile: regCEvil, Private: conflictView})
	if err != nil || res.Ok || len(res.Refusals) != 1 || res.Refusals[0].Where != "configuration.private_scope" || res.Refusals[0].Exit != ExitBlock {
		t.Fatalf("conflict scope mapped to unregistered origin must block 104: got %+v err=%v", res, err)
	}
}

func writePrivateLock(t *testing.T, dir, name string, pkgs map[string]any) string {
	t.Helper()
	all := map[string]any{"": map[string]any{"name": "app", "version": "1.0.0"}}
	for k, v := range pkgs {
		all[k] = v
	}
	return writeJSON(t, dir, name, map[string]any{"lockfileVersion": 3, "packages": all})
}

func TestGraphAndBindingPrivateOrigins(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "http://127.0.0.1:18443/api/packages/org/npm", Namespace: []string{"@corp/*"}},
	}, nil, nil)
	dir := t.TempDir()
	h := Hosts{Private: view}

	// Trusted private artifact (with path prefix + alias) + public artifact.
	lock := writePrivateLock(t, dir, "ok.json", map[string]any{
		"node_modules/pub": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": integrityOf("pub"),
		},
		"node_modules/@corp/lib": map[string]any{
			"version": "2.0.0", "resolved": "http://127.0.0.1:18443/api/packages/org/npm/tarballs/lib-2.0.0.tgz", "integrity": integrityOf("lib"),
		},
		"node_modules/aliased-priv": map[string]any{
			"name": "@corp/tool", "version": "1.2.3", "resolved": "http://127.0.0.1:18443/api/packages/org/npm/@corp%2ftool/-/tool-1.2.3.tgz", "integrity": integrityOf("tool"),
		},
		"node_modules/@corp/lib/node_modules/bundled-helper": map[string]any{
			"version": "0.1.0", "inBundle": true,
		},
	})
	g, err := LoadGraph(lock, h)
	if err != nil {
		t.Fatal(err)
	}
	b := CheckBindable(g, nil)
	if !b.Bound {
		t.Fatalf("expected bound, got unbound: %+v", b.Unbound)
	}
	// Only "pub" is public; private artifacts AND what they bundle are excluded from Identities & CooldownCandidates.
	ids := g.Identities()
	if len(ids) != 1 || ids[0].Name != "pub" {
		t.Fatalf("Identities = %+v, want [pub@1.0.0]", ids)
	}
	cd := CooldownCandidates(Diff(Graph{}, g), g)
	if len(cd) != 1 || cd[0].Name != "pub" {
		t.Fatalf("CooldownCandidates = %+v, want [pub@1.0.0]", cd)
	}

	// Threat 6: public package resolved from a registered private host is NOT bound.
	pubOnPriv := writePrivateLock(t, dir, "pub-on-priv.json", map[string]any{
		"node_modules/lodash": map[string]any{
			"version": "4.17.21", "resolved": "http://127.0.0.1:18443/api/packages/org/npm/lodash/-/lodash-4.17.21.tgz", "integrity": integrityOf("lodash"),
		},
	})
	gPub, err := LoadGraph(pubOnPriv, h)
	if err != nil {
		t.Fatal(err)
	}
	if bPub := CheckBindable(gPub, nil); bPub.Bound || len(bPub.Unbound) != 1 || bPub.Unbound[0].Reason != ReasonOriginNotCanonical {
		t.Fatalf("public on private host: %+v", bPub)
	}

	// Bad private resolved URLs (choice 2A): userinfo, query, fragment, dot-segment, backslash, bare origin, wrong prefix/port/scheme.
	badURLs := map[string]string{
		"userinfo":         "http://u:p@127.0.0.1:18443/api/packages/org/npm/lib.tgz",
		"query":            "http://127.0.0.1:18443/api/packages/org/npm/lib.tgz?tok=1",
		"empty query":      "http://127.0.0.1:18443/api/packages/org/npm/lib.tgz?",
		"fragment":         "http://127.0.0.1:18443/api/packages/org/npm/lib.tgz#x",
		"dotdot":           "http://127.0.0.1:18443/api/packages/org/npm/../other/lib.tgz",
		"encoded dotdot":   "http://127.0.0.1:18443/api/packages/org/npm/%2e%2e/other/lib.tgz",
		"backslash":        "http://127.0.0.1:18443/api/packages/org/npm\\evil/lib.tgz",
		"encoded backsl":   "http://127.0.0.1:18443/api/packages/org/npm%5cevil/lib.tgz",
		"bare origin":      "http://127.0.0.1:18443/api/packages/org/npm",
		"sibling prefix":   "http://127.0.0.1:18443/api/packages/org/npm-evil/lib.tgz",
		"different port":   "http://127.0.0.1:19999/api/packages/org/npm/lib.tgz",
		"different scheme": "https://127.0.0.1:18443/api/packages/org/npm/lib.tgz",
		"public namesake":  "https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz",
	}
	for name, resolved := range badURLs {
		t.Run("bad-url/"+name, func(t *testing.T) {
			p := writePrivateLock(t, dir, "bad-"+strings.ReplaceAll(name, " ", "_")+".json", map[string]any{
				"node_modules/@corp/lib": map[string]any{"version": "1.0.0", "resolved": resolved, "integrity": integrityOf(name)},
			})
			gBad, err := LoadGraph(p, h)
			if err != nil {
				t.Fatal(err)
			}
			if len(gBad.Identities()) != 0 {
				t.Fatalf("private artifact leaked into public Identities: %+v", gBad.Identities())
			}
			if bBad := CheckBindable(gBad, nil); bBad.Bound {
				t.Fatalf("expected unbound for %s (%s)", name, resolved)
			}
		})
	}

	// Missing integrity or shrinkwrap on a private artifact is still unbound.
	noInt := writePrivateLock(t, dir, "no-int.json", map[string]any{
		"node_modules/@corp/lib": map[string]any{
			"version": "1.0.0", "resolved": "http://127.0.0.1:18443/api/packages/org/npm/lib.tgz",
		},
	})
	gNoInt, _ := LoadGraph(noInt, h)
	if bNoInt := CheckBindable(gNoInt, nil); bNoInt.Bound || bNoInt.Unbound[0].Reason != ReasonIntegrityMissing {
		t.Fatalf("missing integrity: %+v", bNoInt)
	}
}

func TestDecidePrivateOriginsOutcomesAndIsolation(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
		"c1":   {Ecosystem: "npm", Origin: "https://one.corp.example", Namespace: []string{"@conf/*"}},
	}, map[string]privtrust.FollowedOrigin{
		"peer": {
			Accepted: "2026-10-01T00:00:00Z", Signer: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
			Registries: map[string]privtrust.Registry{
				"c2": {Ecosystem: "npm", Origin: "https://two.corp.example", Namespace: []string{"@conf/*"}},
			},
		},
	}, []string{"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"})
	dir := t.TempDir()
	h := Hosts{Private: view}

	// 1. Trusted private artifact passes clear even if public evidence/Socket/releases carry a namesake finding.
	trustedLock := writePrivateLock(t, dir, "trusted.json", map[string]any{
		"node_modules/@corp/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://npm.corp.example/@corp/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("corp-lib"),
		},
	})
	gTrusted, err := LoadGraph(trustedLock, h)
	if err != nil {
		t.Fatal(err)
	}
	poisonedEvidence := Evidence{
		SchemaVersion: EvidenceSchema,
		Policy:        Policy{BlockSeverities: []string{"critical"}},
		Identities: []IdentityEvidence{{
			Name: "@corp/lib", Version: "1.0.0", Coverage: CoverageComplete,
			Advisories: []AdvisoryHit{{ID: "GHSA-fake", Severity: "critical", Malware: true}},
		}},
	}
	poisonedSocket := &SocketEvidence{
		SchemaVersion: SocketSchema,
		CachedBlocks:  []SocketBlock{{Name: "@corp/lib", Version: "1.0.0", Line: "BLOCK"}},
		Roots:         []SocketRoot{{Name: "@corp/lib", Version: "1.0.0", Outcome: SocketAdverse, GateExit: 10, Causes: []string{"socket_low_score"}}},
	}
	rep := Decide(Input{Target: gTrusted, Evidence: poisonedEvidence, Socket: poisonedSocket})
	if rep.Outcome.Status != "clear" || rep.Outcome.Exit != 0 {
		t.Fatalf("trusted private should be clear: %+v", rep.Outcome)
	}
	if len(rep.Malice) != 0 || len(rep.Advisories.Introduced) != 0 || len(rep.Records) != 0 || len(rep.Adverse) != 0 {
		t.Fatalf("public evidence leaked onto private artifact: malice=%+v adv=%+v rec=%+v", rep.Malice, rep.Advisories.Introduced, rep.Records)
	}
	if len(rep.PrivateArtifacts) != 1 || rep.PrivateArtifacts[0].Name != "@corp/lib" || rep.PrivateArtifacts[0].Origin != "https://npm.corp.example" ||
		len(rep.PrivateArtifacts[0].Registries) != 1 || rep.PrivateArtifacts[0].Registries[0] != "corp" {
		t.Fatalf("PrivateArtifacts = %+v", rep.PrivateArtifacts)
	}

	// 2. Blocklist STILL blocks a trusted private artifact (104).
	blockedEvidence := Evidence{
		SchemaVersion: EvidenceSchema,
		Policy:        Policy{BlockSeverities: []string{"critical"}},
		Blocklist:     []BlocklistHit{{Name: "@corp/lib", Reason: "compromised"}},
	}
	rep = Decide(Input{Target: gTrusted, Evidence: blockedEvidence})
	if rep.Outcome.Status != "stopped" || rep.Outcome.Class != ClassMalice || rep.Outcome.Exit != ExitBlock {
		t.Fatalf("blocklist on private: %+v", rep.Outcome)
	}

	// 2b. A blocklist nobody read is a gap, not a clear, though no public identity was asked about.
	unread := Evidence{SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}}, Unread: "the advisory reader exited 1"}
	rep = Decide(Input{Target: gTrusted, Evidence: unread})
	if rep.Outcome.Class != ClassMissingEvidence || rep.Outcome.Exit != ExitOperator || len(rep.Coverage) != 1 || rep.Coverage[0].Cause != GapBlocklist {
		t.Fatalf("unread blocklist: %+v %+v", rep.Outcome, rep.Coverage)
	}
	rep = Decide(Input{Target: gTrusted, Evidence: unread, Confirmations: Confirmations{SchemaVersion: 1, EvidenceGap: true}})
	if rep.Outcome.Status != "clear" || !rep.Unjudged {
		t.Fatalf("the operator goes on without it, and the lockfile is not recorded as judged: %+v", rep.Outcome)
	}

	// 3. Public namesake (AC2) -> Malice (private_origin, 104) decided first; override installs public namesake with no public evidence, never recorded.
	namesakeLock := writePrivateLock(t, dir, "namesake.json", map[string]any{
		"node_modules/@corp/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("namesake"),
		},
	})
	gNamesake, _ := LoadGraph(namesakeLock, h)
	if len(gNamesake.Identities()) != 0 {
		t.Fatalf("namesake leaked into Identities: %+v", gNamesake.Identities())
	}
	emptyEv := Evidence{SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}}}
	rep = Decide(Input{Target: gNamesake, Evidence: emptyEv})
	if rep.Outcome.Status != "stopped" || rep.Outcome.Class != ClassMalice || rep.Outcome.Exit != ExitBlock {
		t.Fatalf("namesake outcome = %+v, want stopped/malice/104", rep.Outcome)
	}
	if len(rep.Malice) != 1 || rep.Malice[0].Signal != MaliceSignalPrivateOrigin || rep.Malice[0].Name != "@corp/lib" {
		t.Fatalf("namesake malice = %+v", rep.Malice)
	}
	if len(rep.Outstanding) != 1 || len(rep.Outstanding[0].Items) != 1 || rep.Outstanding[0].Items[0].Signal != MaliceSignalPrivateOrigin {
		t.Fatalf("namesake outstanding = %+v", rep.Outstanding)
	}
	if len(rep.PrivateArtifacts) != 0 {
		t.Fatalf("namesake must not appear in PrivateArtifacts: %+v", rep.PrivateArtifacts)
	}
	// Typed override for the public namesake clears malice and binds canonical public tarball, never recording.
	repOverride := Decide(Input{
		Target: gNamesake, Evidence: emptyEv,
		Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{{Name: "@corp/lib", Version: "1.0.0"}}},
	})
	if repOverride.Outcome.Status != "clear" || repOverride.Outcome.Exit != 0 || !repOverride.Bindability.Bound {
		t.Fatalf("namesake override: outcome=%+v bind=%+v", repOverride.Outcome, repOverride.Bindability)
	}
	if len(repOverride.PrivateArtifacts) != 0 || len(repOverride.Records) != 0 || len(repOverride.ConfirmedRecords) != 0 {
		t.Fatalf("namesake override must not record or list as trusted private: %+v", repOverride)
	}

	// 4. Foreign non-canonical host violation -> Malice (104); even when overridden, stays unbound (102).
	foreignLock := writePrivateLock(t, dir, "foreign.json", map[string]any{
		"node_modules/@corp/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://evil.example/lib.tgz", "integrity": integrityOf("evil"),
		},
	})
	gForeign, _ := LoadGraph(foreignLock, h)
	rep = Decide(Input{Target: gForeign, Evidence: emptyEv})
	if rep.Outcome.Class != ClassMalice || rep.Outcome.Exit != ExitBlock {
		t.Fatalf("foreign violation: %+v", rep.Outcome)
	}
	rep = Decide(Input{Target: gForeign, Evidence: emptyEv, Confirmations: Confirmations{SchemaVersion: 1, Malice: []Identity{{Name: "@corp/lib", Version: "1.0.0"}}}})
	if rep.Outcome.Status != "unbound" || rep.Outcome.Exit != ExitOperator {
		t.Fatalf("foreign overridden must stay unbound: %+v", rep.Outcome)
	}

	// 5. Public package mounted under a private alias -> Malice (private_origin, 104).
	aliasAttack := writePrivateLock(t, dir, "alias-attack.json", map[string]any{
		"node_modules/@corp/sneaky": map[string]any{
			"name": "evil-public", "version": "1.0.0", "resolved": "https://registry.npmjs.org/evil-public/-/evil-public-1.0.0.tgz", "integrity": integrityOf("sneaky"),
		},
	})
	gAliasAttack, _ := LoadGraph(aliasAttack, h)
	if len(gAliasAttack.Identities()) != 0 {
		t.Fatalf("private alias leaked into Identities: %+v", gAliasAttack.Identities())
	}
	rep = Decide(Input{Target: gAliasAttack, Evidence: emptyEv})
	if rep.Outcome.Class != ClassMalice || rep.Outcome.Exit != ExitBlock || rep.Malice[0].Name != "@corp/sneaky" {
		t.Fatalf("alias attack: outcome=%+v malice=%+v", rep.Outcome, rep.Malice)
	}

	// 6. Conflicting origins resolved under one of them -> private_origin_review (102), confirmable once.
	conflictLock := writePrivateLock(t, dir, "conflict.json", map[string]any{
		"node_modules/@conf/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://one.corp.example/@conf/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("conf"),
		},
	})
	gConf, _ := LoadGraph(conflictLock, h)
	if len(gConf.Identities()) != 0 {
		t.Fatalf("conflict leaked into Identities: %+v", gConf.Identities())
	}
	rep = Decide(Input{Target: gConf, Evidence: emptyEv})
	if rep.Outcome.Status != "stopped" || rep.Outcome.Class != ClassPrivateReview || rep.Outcome.Exit != ExitOperator {
		t.Fatalf("conflict outcome = %+v, want stopped/private_origin_review/102", rep.Outcome)
	}
	repConf := Decide(Input{
		Target: gConf, Evidence: emptyEv,
		Confirmations: Confirmations{SchemaVersion: 1, PrivateReview: []Identity{{Name: "@conf/lib", Version: "1.0.0"}}},
	})
	if repConf.Outcome.Status != "clear" || !repConf.Unjudged || !repConf.Bindability.Bound {
		t.Fatalf("conflict confirmed: outcome=%+v unjudged=%v bind=%+v", repConf.Outcome, repConf.Unjudged, repConf.Bindability)
	}

	// 7. Conflicting origins resolved from registry.npmjs.org -> Malice (104), NOT merely review!
	conflictPublic := writePrivateLock(t, dir, "conflict-pub.json", map[string]any{
		"node_modules/@conf/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/@conf/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("conf-pub"),
		},
	})
	gConfPub, _ := LoadGraph(conflictPublic, h)
	rep = Decide(Input{Target: gConfPub, Evidence: emptyEv})
	if rep.Outcome.Class != ClassMalice || rep.Outcome.Exit != ExitBlock {
		t.Fatalf("conflict on public registry must be malice 104: %+v", rep.Outcome)
	}

	// 8. Bundled private package inside public parent -> private_origin_review (102), never public evidence.
	bundledLock := writePrivateLock(t, dir, "bundled.json", map[string]any{
		"node_modules/host-pub": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/host-pub/-/host-pub-1.0.0.tgz", "integrity": integrityOf("host-pub"),
		},
		"node_modules/host-pub/node_modules/@corp/inner": map[string]any{
			"version": "1.0.0", "inBundle": true,
		},
	})
	gBundled, _ := LoadGraph(bundledLock, h)
	if ids := gBundled.Identities(); len(ids) != 1 || ids[0].Name != "host-pub" {
		t.Fatalf("bundled private leaked into Identities: %+v", ids)
	}
	pubEv := Evidence{
		SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}},
		Identities: []IdentityEvidence{{Name: "host-pub", Version: "1.0.0", Coverage: CoverageComplete}},
	}
	rep = Decide(Input{Target: gBundled, Evidence: pubEv})
	if rep.Outcome.Class != ClassPrivateReview || rep.Outcome.Exit != ExitOperator || rep.PrivateReview[0].Cause != PrivateReviewBundled {
		t.Fatalf("bundled private: outcome=%+v review=%+v", rep.Outcome, rep.PrivateReview)
	}
	rep = Decide(Input{Target: gBundled, Evidence: pubEv, Confirmations: Confirmations{SchemaVersion: 1, PrivateReview: []Identity{{Name: "@corp/inner", Version: "1.0.0"}}}})
	if rep.Outcome.Status != "clear" || !rep.Unjudged {
		t.Fatalf("bundled private confirmed: outcome=%+v unjudged=%v", rep.Outcome, rep.Unjudged)
	}

	// 9. Missing resolved on private entry -> unbound (102, origin_missing) without
	// offering a dead-end review prompt, and never enters public Identities.
	missingRes := writePrivateLock(t, dir, "missing-res.json", map[string]any{
		"node_modules/@corp/lib": map[string]any{"version": "1.0.0", "integrity": integrityOf("m")},
	})
	gMissing, _ := LoadGraph(missingRes, h)
	if len(gMissing.Identities()) != 0 {
		t.Fatalf("missing resolved private leaked into Identities: %+v", gMissing.Identities())
	}
	rep = Decide(Input{Target: gMissing, Evidence: emptyEv})
	if rep.Outcome.Status != "unbound" || rep.Outcome.Exit != ExitOperator || len(rep.PrivateReview) != 0 {
		t.Fatalf("missing resolved must be unbound without dead-end prompt: outcome=%+v review=%+v", rep.Outcome, rep.PrivateReview)
	}
}

func TestPrivateOriginPart1GapClosures(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp":  {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
		"conf1": {Ecosystem: "npm", Origin: "https://one.corp.example", Namespace: []string{"@conf/*"}},
	}, map[string]privtrust.FollowedOrigin{
		"peer": {
			Accepted: "2026-10-01T00:00:00Z", Signer: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
			Registries: map[string]privtrust.Registry{
				"conf2": {Ecosystem: "npm", Origin: "https://two.corp.example", Namespace: []string{"@conf/*"}},
			},
		},
	}, []string{"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"})
	h := Hosts{Private: view}
	dir := t.TempDir()

	// Gap 1: CheckBindable rejects unconfirmed PrivateLaneConflict with ReasonPrivateOriginConflict,
	// and Decide lets an accompanying adverse_advisory resolve before private_origin_review -> Bound=true.
	conflictLock := writePrivateLock(t, dir, "gap1-conflict.json", map[string]any{
		"node_modules/@conf/lib": map[string]any{
			"version": "1.0.0", "resolved": "https://one.corp.example/@conf/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("c1"),
		},
		"node_modules/pub": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": integrityOf("p1"),
		},
	})
	gConf, err := LoadGraph(conflictLock, h)
	if err != nil {
		t.Fatal(err)
	}
	bindUnconfirmed := CheckBindable(gConf, nil)
	if bindUnconfirmed.Bound || len(bindUnconfirmed.Unbound) != 1 || bindUnconfirmed.Unbound[0].Reason != ReasonPrivateOriginConflict {
		t.Fatalf("unconfirmed conflict CheckBindable = %+v, want single %s", bindUnconfirmed, ReasonPrivateOriginConflict)
	}
	evAdverse := Evidence{
		SchemaVersion: EvidenceSchema,
		Policy:        Policy{BlockSeverities: []string{"critical"}},
		Identities: []IdentityEvidence{{
			Name: "pub", Version: "1.0.0", Coverage: CoverageComplete,
			Advisories: []AdvisoryHit{{ID: "GHSA-high-1", Severity: "high"}},
		}},
	}
	repAdv := Decide(Input{Target: gConf, Evidence: evAdverse})
	if repAdv.Outcome.Status != "stopped" || repAdv.Outcome.Class != ClassAdverseAdvisory {
		t.Fatalf("conflict + adverse should stop on adverse_advisory first, not unbound: %+v", repAdv.Outcome)
	}

	// Gap 2: commandExcluded — a confirmed PrivateReview excludes the whole command from Records and ConfirmedRecords
	// even when a clean public named root is installed alongside it (control: without conflict, pub IS in Records).
	pubOnlyLock := writePrivateLock(t, dir, "gap2-pubonly.json", map[string]any{
		"node_modules/pub": map[string]any{
			"version": "1.0.0", "resolved": "https://registry.npmjs.org/pub/-/pub-1.0.0.tgz", "integrity": integrityOf("p1"),
		},
	})
	gPubOnly, _ := LoadGraph(pubOnlyLock, h)
	cleanPubEv := Evidence{
		SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}},
		Identities: []IdentityEvidence{{Name: "pub", Version: "1.0.0", Coverage: CoverageComplete}},
	}
	sockPub := &SocketEvidence{
		SchemaVersion: SocketSchema,
		Roots:         []SocketRoot{{Name: "pub", Version: "1.0.0", Outcome: SocketClear}},
	}
	repControl := Decide(Input{Target: gPubOnly, Evidence: cleanPubEv, Socket: sockPub})
	if repControl.Outcome.Status != "clear" || len(repControl.Records) != 1 || repControl.Records[0].Name != "pub" {
		t.Fatalf("control pub-only Records = %+v (outcome=%+v), want [pub]", repControl.Records, repControl.Outcome)
	}
	repWithConf := Decide(Input{
		Target: gConf, Evidence: cleanPubEv, Socket: sockPub,
		Confirmations: Confirmations{SchemaVersion: 1, PrivateReview: []Identity{{Name: "@conf/lib", Version: "1.0.0"}}},
	})
	if repWithConf.Outcome.Status != "clear" || !repWithConf.Bindability.Bound || !repWithConf.Unjudged {
		t.Fatalf("confirmed conflict with pub root: outcome=%+v bind=%+v unjudged=%v", repWithConf.Outcome, repWithConf.Bindability, repWithConf.Unjudged)
	}
	if len(repWithConf.Records) != 0 || len(repWithConf.ConfirmedRecords) != 0 {
		t.Fatalf("confirmed PrivateReview must exclude whole command from Records/ConfirmedRecords: records=%+v confirmed=%+v", repWithConf.Records, repWithConf.ConfirmedRecords)
	}

	// Gap 3: maliceItems privName clause — aliased entry node_modules/@corp/alias mounting public package `pub`
	// has occ.Name="pub" and occ.PrivateName="@corp/alias"; blocklist hit on "@corp/alias" must raise blocklist malice.
	aliasBlockLock := writePrivateLock(t, dir, "gap3-alias-block.json", map[string]any{
		"node_modules/@corp/alias": map[string]any{
			"name": "pub", "version": "1.0.0",
			"resolved": "https://npm.corp.example/@corp/alias/-/alias-1.0.0.tgz", "integrity": integrityOf("ab"),
		},
	})
	gAliasBlock, _ := LoadGraph(aliasBlockLock, h)
	evBlock := Evidence{
		SchemaVersion: EvidenceSchema, Policy: Policy{BlockSeverities: []string{"critical"}},
		Blocklist: []BlocklistHit{{Name: "@corp/alias", Reason: "blocked alias"}},
	}
	repBlock := Decide(Input{Target: gAliasBlock, Evidence: evBlock})
	foundBlock := false
	for _, m := range repBlock.Malice {
		if m.Signal == "blocklist" && m.Name == "@corp/alias" {
			foundBlock = true
		}
	}
	if !foundBlock {
		t.Fatalf("expected blocklist malice on aliased privName @corp/alias, got %+v", repBlock.Malice)
	}

	// Gap 4: graph.go pass 2 cover.PrivateLane == "" alone — bundled public member `helper` inside a covering
	// artifact `@corp/app` resolved from registry.npmjs.org (public namesake: cover.Host == registry.npmjs.org
	// so hostEligible == true; ONLY cover.PrivateLane == "" keeps `helper` out of Identities).
	namesakeBundleLock := writePrivateLock(t, dir, "gap4-namesake-bundle.json", map[string]any{
		"node_modules/@corp/app": map[string]any{
			"version":  "1.0.0",
			"resolved": "https://registry.npmjs.org/@corp/app/-/app-1.0.0.tgz", "integrity": integrityOf("app"),
		},
		"node_modules/@corp/app/node_modules/helper": map[string]any{
			"version": "1.0.0", "inBundle": true,
		},
	})
	gNB, err := LoadGraph(namesakeBundleLock, h)
	if err != nil {
		t.Fatal(err)
	}
	if ids := gNB.Identities(); len(ids) != 0 {
		t.Fatalf("bundled public member under public-namesake private cover leaked into Identities: %+v", ids)
	}

	// Gap 5: bindReasons ReasonPrivateCaseMismatch on both standalone and bundled occurrences.
	caseStandaloneLock := writePrivateLock(t, dir, "gap5-case-standalone.json", map[string]any{
		"node_modules/@CORP/lib": map[string]any{
			"version":  "1.0.0",
			"resolved": "https://registry.npmjs.org/@CORP/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("cs"),
		},
	})
	gCS, _ := LoadGraph(caseStandaloneLock, h)
	bCS := CheckBindable(gCS, nil)
	hasCaseReason := func(b Bindability) bool {
		for _, u := range b.Unbound {
			if u.Reason == ReasonPrivateCaseMismatch {
				return true
			}
		}
		return false
	}
	if bCS.Bound || !hasCaseReason(bCS) {
		t.Fatalf("standalone case mismatch CheckBindable = %+v, want %s", bCS, ReasonPrivateCaseMismatch)
	}
	caseBundledLock := writePrivateLock(t, dir, "gap5-case-bundled.json", map[string]any{
		"node_modules/host": map[string]any{
			"version":  "1.0.0",
			"resolved": "https://registry.npmjs.org/host/-/host-1.0.0.tgz", "integrity": integrityOf("h"),
		},
		"node_modules/host/node_modules/@CORP/inner": map[string]any{
			"version": "1.0.0", "inBundle": true,
		},
	})
	gCB, _ := LoadGraph(caseBundledLock, h)
	bCB := CheckBindable(gCB, nil)
	if bCB.Bound || !hasCaseReason(bCB) {
		t.Fatalf("bundled case mismatch CheckBindable = %+v, want %s", bCB, ReasonPrivateCaseMismatch)
	}
}

func TestFilterForScan(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{
		"corp": {Ecosystem: "npm", Origin: "https://npm.corp.example", Namespace: []string{"@corp/*"}},
	}, nil, nil)
	dir := t.TempDir()

	// 1. Public-only project: Filtered == false, writes nothing.
	pubLock := writePrivateLock(t, dir, "pub-lock.json", map[string]any{
		"node_modules/left-pad": map[string]any{
			"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "integrity": integrityOf("lp"),
		},
	})
	pubMan := writeJSON(t, dir, "pub-pkg.json", map[string]any{
		"name": "app", "version": "1.0.0", "dependencies": map[string]any{"left-pad": "1.3.0"},
	})
	outPub := filepath.Join(dir, "stage-pub")
	res, err := FilterForScan(pubLock, pubMan, outPub, view)
	if err != nil || res.Filtered || res.Omitted != 0 {
		t.Fatalf("public-only filter = %+v err=%v", res, err)
	}
	if _, err := os.Stat(outPub); !os.IsNotExist(err) {
		t.Fatalf("public-only filter should not create stage dir")
	}

	// 2. Mixed project: private root, private dep, bundled child inside private dep, aliased private dep,
	// v2 legacy dependencies map, and public dep -> strips all private & covered entries, keeps public.
	mixLock := writeJSON(t, dir, "mix-lock.json", map[string]any{
		"name":            "@corp/app",
		"lockfileVersion": 2,
		"packages": map[string]any{
			"": map[string]any{
				"name": "@corp/app", "version": "1.0.0",
				"dependencies": map[string]any{"@corp/lib": "1.0.0", "alias-priv": "npm:@corp/secret@2.0.0", "left-pad": "1.3.0"},
			},
			"node_modules/@corp/lib": map[string]any{
				"version": "1.0.0", "resolved": "https://npm.corp.example/@corp/lib/-/lib-1.0.0.tgz", "integrity": integrityOf("cl"),
			},
			"node_modules/@corp/lib/node_modules/bundled-helper": map[string]any{
				"version": "1.0.0", "inBundle": true,
			},
			"node_modules/alias-priv": map[string]any{
				"name": "@corp/secret", "version": "2.0.0",
				"resolved": "https://npm.corp.example/@corp/secret/-/secret-2.0.0.tgz", "integrity": integrityOf("cs"),
			},
			"node_modules/alias-priv/node_modules/bundled-under-alias": map[string]any{
				"version": "1.0.0", "inBundle": true,
			},
			"node_modules/left-pad": map[string]any{
				"version": "1.3.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", "integrity": integrityOf("lp"),
			},
		},
		"dependencies": map[string]any{
			"@corp/lib":  map[string]any{"version": "1.0.0"},
			"alias-priv": map[string]any{"version": "npm:@corp/secret@2.0.0"},
			"left-pad":   map[string]any{"version": "1.3.0"},
		},
	})
	mixMan := writeJSON(t, dir, "mix-pkg.json", map[string]any{
		"name": "@corp/app", "version": "1.0.0",
		"dependencies": map[string]any{"@corp/lib": "1.0.0", "alias-priv": "npm:@corp/secret@2.0.0", "left-pad": "1.3.0"},
	})
	outMix := filepath.Join(dir, "stage-mix")
	res, err = FilterForScan(mixLock, mixMan, outMix, view)
	if err != nil || !res.Filtered || res.Omitted != 4 {
		t.Fatalf("mixed filter = %+v err=%v, want Filtered=true Omitted=4", res, err)
	}
	fLock, err := os.ReadFile(filepath.Join(outMix, "package-lock.json"))
	if err != nil {
		t.Fatal(err)
	}
	fMan, err := os.ReadFile(filepath.Join(outMix, "package.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"@corp/app", "@corp/lib", "@corp/secret", "bundled-helper", "bundled-under-alias", "alias-priv", "npm.corp.example"} {
		if strings.Contains(string(fLock), secret) {
			t.Fatalf("filtered lockfile leaked %q:\n%s", secret, fLock)
		}
		if strings.Contains(string(fMan), secret) {
			t.Fatalf("filtered manifest leaked %q:\n%s", secret, fMan)
		}
	}
	if !strings.Contains(string(fLock), "left-pad") || !strings.Contains(string(fMan), "left-pad") {
		t.Fatalf("filtered outputs dropped public dependency left-pad")
	}
}

func TestReadConfirmationsPrivateReview(t *testing.T) {
	withPR := `{"schema_version":1,"malice":[],"evidence_gap":false,"socket":[],"private_review":[{"name":"@corp/lib","version":"1.0.0"}],"answered":[]}`
	c, err := ReadConfirmations([]byte(withPR))
	if err != nil || len(c.PrivateReview) != 1 || c.PrivateReview[0].Name != "@corp/lib" {
		t.Fatalf("got %+v err=%v", c, err)
	}
	for name, raw := range map[string]string{
		"not list":        `{"schema_version":1,"malice":[],"evidence_gap":false,"socket":[],"private_review":{},"answered":[]}`,
		"missing version": `{"schema_version":1,"malice":[],"evidence_gap":false,"socket":[],"private_review":[{"name":"@corp/lib"}],"answered":[]}`,
		"empty name":      `{"schema_version":1,"malice":[],"evidence_gap":false,"socket":[],"private_review":[{"name":"","version":"1.0.0"}],"answered":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadConfirmations([]byte(raw)); err == nil {
				t.Fatalf("expected error for %s", name)
			}
		})
	}
}

func TestReportDocumentPrivateOrigins(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	judged := []byte(`{"target":"sha256:` + strings.Repeat("a", 64) + `","baseline":"none"}`)
	graph := []byte(`{"graph":{"occurrences":[{}]}}`)

	// 1. Trusted private artifact keeps host only (never path, port, or credentials).
	for origin, host := range map[string]string{
		"http://127.0.0.1:18443/api/packages/org/npm": "127.0.0.1",
		"http://[::1]:18443/api/packages/org/npm":     "[::1]",
		"https://[2001:DB8::a]/api/packages/org/npm":  "[2001:db8::a]",
	} {
		rawRep, _ := json.Marshal(Report{
			SchemaVersion:    ReportSchema,
			Baseline:         BaselineStatus{Source: baselineEmpty},
			Outcome:          Outcome{Status: "clear"},
			PrivateArtifacts: []PrivateArtifact{{Name: "@corp/lib", Version: "1.0.0", Origin: origin, Registries: []string{"corp"}}},
		})
		doc, err := BuildReportDocument(ReportInputs{
			Now: now, SafeVersion: "1.0.0", Verb: "install", DryRun: true, Status: 0,
			Report: rawRep, Graph: graph, Judged: judged,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Decision.PrivateArtifacts) != 1 || doc.Decision.PrivateArtifacts[0].Host != host {
			t.Fatalf("%s: PrivateArtifacts = %+v, want the host %s", origin, doc.Decision.PrivateArtifacts, host)
		}
		marshaled, err := MarshalReportDocument(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckReportDocument(marshaled); err != nil {
			t.Fatalf("CheckReportDocument failed: %v", err)
		}
		if strings.Contains(string(marshaled), "18443") || strings.Contains(string(marshaled), "/api/packages") {
			t.Fatalf("report leaked port or path: %s", marshaled)
		}
	}
	for _, host := range []string{"[::1", "[::1]:80", "[127.0.0.1]", "[fe80::1%eth0]", "[]", "::1", "a:80"} {
		if goodHost(host) {
			t.Errorf("%q is accepted as a host", host)
		}
	}

	// 2. private_origin malice & private_origin_review class + prompt round-trip cleanly.
	rBlocked := Report{
		SchemaVersion: ReportSchema,
		Baseline:      BaselineStatus{Source: baselineEmpty},
		Outcome:       Outcome{Status: "stopped", Class: ClassMalice, Exit: ExitBlock},
		Malice:        []MaliceItem{{Signal: MaliceSignalPrivateOrigin, Name: "@corp/lib", Versions: []string{"1.0.0"}, Reason: "resolved from https://registry.npmjs.org/@corp/lib/-/lib-1.0.0.tgz"}},
		Classes: []ClassOutcome{
			{Class: ClassMalice, Exit: ExitBlock, AtStake: 1, Outstanding: 1},
			{Class: ClassPrivateReview, Exit: ExitOperator, AtStake: 1, Outstanding: 0},
		},
	}
	rawBlocked, _ := json.Marshal(rBlocked)
	doc2, err := BuildReportDocument(ReportInputs{
		Now: now, SafeVersion: "1.0.0", Verb: "install", Status: ExitBlock,
		Report: rawBlocked, Graph: graph, Judged: judged,
		Prompts: []byte("private_origin_review\taccepted\nmalice\tdeclined\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := MarshalReportDocument(doc2)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReportDocument(m2); err != nil {
		t.Fatalf("CheckReportDocument(blocked): %v", err)
	}
	if len(doc2.Decision.Malice) != 1 || doc2.Decision.Malice[0].Signal != MaliceSignalPrivateOrigin || len(doc2.Prompts) != 2 || doc2.Prompts[0].Class != ClassPrivateReview {
		t.Fatalf("doc2 = %s", m2)
	}
}
