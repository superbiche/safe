package main

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
)

func TestPrivateOperatorBoundary(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, args := range [][]string{{"add", "id", "--bad"}, {"remove", "id"}, {"rm", "id"}, {"forget-origin", "peer"}} {
		_, diag := nativeList(t, 102, append([]string{"private-registry"}, args...)...)
		if !strings.Contains(diag, "interactive operator terminal") {
			t.Fatal(diag)
		}
	}
	body, _ := nativeList(t, 0, "private-registry", "ls", "--json")
	if body != "{\"registries\":[],\"conflicts\":[]}\n" {
		t.Fatal(body)
	}
	var out, diag bytes.Buffer
	if rc := nativeRun([]string{"private-registry"}, &out, &diag); rc != 0 || out.Len() != 0 || diag.String() != runInfo+"no private registries\n" {
		t.Fatal(rc, out.String(), diag.String())
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestPrivateEdits(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	s := privateStores(r)
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	edit := func(want int, verb string, args ...string) string {
		t.Helper()
		var diag bytes.Buffer
		if rc := editPrivate(r, verb, args, true, &diag); rc != want {
			t.Fatalf("%s %q: %d %s", verb, args, rc, diag.String())
		}
		return diag.String()
	}
	for _, args := range [][]string{{"bad", "--reason", "x"}, {"bad", "--namespace"}, {"bad", "--ecosystem", "npm", "--origin", "url"}, {"bad", "--ecosystem", "go", "--namespace", "x"}} {
		edit(1, "add", args...)
	}
	if _, err := os.Stat(s.Config); !os.IsNotExist(err) {
		t.Fatal("seeded before option checks")
	}
	edit(0, "add", "team", "--ecosystem", "bun", "--origin", "https://REG.test:443/npm/", "--owner", "R&D", "--namespace", "@z/*", "--namespace", "@a/*", "--namespace", "@z/*")
	policy := read(s.Policy)
	if !strings.Contains(policy, "R&D") || strings.Contains(policy, "reason") {
		t.Fatal(policy)
	}
	if info, err := os.Stat(s.Policy); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	edit(1, "add", "overlap", "--ecosystem", "npm", "--origin", "https://other.test", "--namespace", "@a/one")
	if msg := edit(1, "add", "bad", "--ecosystem", "npm", "--origin", "https://user:private-marker@reg.test", "--namespace", "@b/*"); strings.Contains(msg, "private-marker") {
		t.Fatal("credential printed")
	}
	edit(0, "add", "p", "--ecosystem", "uv", "--origin", "https://reg.test", "--namespace", "My_Pkg")
	edit(0, "remove", "p")
	edit(0, "add", "g", "--ecosystem", "golang", "--origin", "https://reg.test", "--namespace", "example.test/mod")
	edit(0, "remove", "g")
	if read(s.Policy) != policy {
		t.Fatal("unrelated changes")
	}
	fp := strings.Repeat("A", 40)
	write(s.Config, `{"follow":{"signers":["`+fp+`"]}}`)
	ledger := `{"origins":{"peer":{"signer":"` + fp + `","accepted":"2026-01-02T03:04:05Z","registries":{"other":{"ecosystem":"npm","origin":"https://other.test","namespace":["@a/*","@b/*"]}}}}}`
	write(s.FollowState, ledger)
	edit(1, "add", "other", "--ecosystem", "npm", "--origin", "https://reg.test", "--namespace", "@b/one")
	var out, diag bytes.Buffer
	if rc := nativeRun([]string{"private-registry", "ls"}, &out, &diag); rc != 1 || out.String() != "local\tteam\tnpm\thttps://reg.test/npm\t@a/*,@z/*\nfollowed (peer)\tother\tnpm\thttps://other.test\t@a/*,@b/*\n" || !strings.HasPrefix(diag.String(), "CONFLICT: ") {
		t.Fatal(rc, out.String(), diag.String())
	}
	doc, _ := nativeList(t, 0, "--no-init", "private-registry", "list", "--json")
	var l privtrust.Listing
	if json.Unmarshal([]byte(doc), &l) != nil || len(l.Conflicts) != 1 || len(l.Registries) != 2 || strings.Contains(doc, "R&D") {
		t.Fatal(doc)
	}
	if read(s.Policy) != policy || read(s.FollowState) != ledger {
		t.Fatal("list or overlap changed stores")
	}
	// A signer list that cannot be read must not pass for an empty one: the peer's
	// namespaces would stop being private.
	valid := read(s.Config)
	for _, bad := range []string{`{"follow":{"signers":"` + fp + `"}}`, `{"follow":{"signers":["typo"]}}`, "{"} {
		write(s.Config, bad)
		edit(1, "add", "blind", "--ecosystem", "npm", "--origin", "https://reg.test", "--namespace", "@b/two")
		if _, msg := nativeList(t, 1, "--no-init", "private-registry", "list"); !strings.Contains(msg, "follow.signers") {
			t.Fatal(msg)
		}
		if read(s.Policy) != policy {
			t.Fatal("added a registry without the followed ones")
		}
	}
	write(s.Config, valid)
	edit(0, "forget-origin", "peer")
	edit(1, "forget-origin", "peer")
	if read(s.Policy) != policy || strings.Contains(read(s.FollowState), "peer") {
		t.Fatal("wrong store changed")
	}
	write(s.Config, "{")
	edit(0, "remove", "team")
	if !strings.Contains(read(s.Policy), `"registries": {}`) {
		t.Fatal(read(s.Policy))
	}
	log := read(r.Data + "/run/audit.log")
	if strings.Count(log, "\n") != 7 || !strings.Contains(log, "PRIVATE_REGISTRY_ADDED | ecosystem=npm origin=https://reg.test/npm namespace=@a/*,@z/*") || !strings.Contains(log, "follow:peer | TRUST | interactive | PRIVATE_ORIGIN_FORGOTTEN") || !strings.Contains(log, "PRIVATE_REGISTRY_REMOVED") {
		t.Fatal(log)
	}
}

func TestPrivateRefresh(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	dir := r.Home + "/Sync/state/safe/"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	calls := 0
	sign := func() int { calls++; return 1 }
	refreshExport(r, "private-registry", true, &diag, sign)
	if calls != 0 {
		t.Fatal("unsolicited signing")
	}
	host, _ := shortHost()
	for i, kind := range []string{"private-registries", "host-allow"} {
		if err := os.WriteFile(dir+kind+"."+host+".json", nil, 0600); err != nil {
			t.Fatal(err)
		}
		refreshExport(r, "private-registry", true, &diag, sign)
		if calls != i+1 || !strings.Contains(diag.String(), "inspect the statement") {
			t.Fatal(calls, diag.String())
		}
	}
	if err := os.MkdirAll(r.Config+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateStores(r).Config, []byte(`{"follow":{"auto_export":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	refreshExport(r, "private-registry", true, &diag, sign)
	if calls != 2 {
		t.Fatal("disabled signing")
	}
}

func TestPrivateCommittedAuditFailure(t *testing.T) {
	useRoots(t, t.TempDir())
	r, _ := loadRoots()
	if err := os.MkdirAll(r.Data+"/run/audit.log", 0700); err != nil {
		t.Fatal(err)
	}
	var diag bytes.Buffer
	rc := editPrivate(r, "add", []string{"team", "--ecosystem", "npm", "--origin", "https://reg.test", "--namespace", "@p/*"}, false, &diag)
	if rc != 1 || !strings.Contains(diag.String(), "already committed") {
		t.Fatal(rc, diag.String())
	}
	if _, err := os.Stat(privateStores(r).Config); !os.IsNotExist(err) {
		t.Fatal("seeded config under --no-init")
	}
	doc, _ := nativeList(t, 0, "private-registry", "list", "--json")
	if !strings.Contains(doc, `"id":"team"`) {
		t.Fatal(doc)
	}
}
