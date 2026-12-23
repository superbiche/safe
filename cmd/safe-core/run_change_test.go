package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/runstore"
)

func TestRetiredWriterProtocols(t *testing.T) {
	previous := loadRoots
	loadRoots = func() (roots.Roots, error) {
		t.Fatal("looked up roots for a retired writer")
		return roots.Roots{}, os.ErrInvalid
	}
	t.Cleanup(func() { loadRoots = previous })
	reject := func(args ...string) {
		t.Helper()
		in := strings.NewReader("caller")
		var out, diag strings.Builder
		if rc := run(args, in, &out, &diag); rc != 2 || in.Len() != 6 || out.Len() != 0 || diag.Len() != 0 {
			t.Fatalf("%q: rc=%d, remaining=%d, stdout=%q, stderr=%q", args, rc, in.Len(), out.String(), diag.String())
		}
	}
	for _, verb := range []string{"link", "link-force", "unlink"} {
		reject("run-link", verb)
		reject("run-link", verb, "--checked")
	}
	for _, label := range []string{"interactive", "non-tty"} {
		reject("run-change", "block", "add", label, "90", "pkg")
		reject("run-change", "host-allow", "remove", label, "90", "pkg")
		reject("run-change", "scripts-allow", "remove", label, "90", "pkg")
		reject("run-change", "one-shot-project", "add", label, "90")
		reject("run-change", "private-registry", "remove", label, "90", "init", "id")
	}
}

func TestNativeGrantBoundary(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, args := range [][]string{{"host-allow", "add", "example@1.2.3", "--accept-block"}, {"host-allow", "update", "example@1.2.3", "--bad"}, {"one-shot-project", "add"}, {"one-shot-project", "rm", "--", "a\nb"}, {"one-shot-project", "remove"}, {"scripts-allow", "add", "example@1.2.3", "--bad"}} {
		nativeList(t, 102, append([]string{"--no-init"}, args...)...)
		var reply, diag bytes.Buffer
		if args[1] == "rm" {
			args[1] = "remove"
		}
		argv := append([]string{"run-change", args[0], args[1], "checked-interactive", "90"}, args[2:]...)
		in := strings.NewReader("operator input")
		if rc := run(argv, in, &reply, &diag); rc != 0 || reply.String() != "run-change/2\x00"+args[0]+"\x00"+args[1]+"\x00102\x00end\x00" || !strings.Contains(diag.String(), "operator terminal") || in.Len() != 14 {
			t.Fatal(args, rc, reply.String(), diag.String())
		}
	}
	for _, words := range []string{"", "host-allow add checked-interactive 90", "host-allow update checked-interactive 90", "host-allow remove checked-interactive 90", "host-allow remove checked-non-tty 90 a b", "scripts-allow add checked-interactive 1 pkg", "scripts-allow remove checked-interactive 90", "one-shot-project list checked-interactive 90", "one-shot-project add bad 90", "scripts-allow remove checked-interactive 90 a b"} {
		if rc := runChange(strings.Fields(words), nil, io.Discard, io.Discard); rc != 2 {
			t.Fatal(words, rc)
		}
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}

func TestProjectChangeNotice(t *testing.T) {
	dir := t.TempDir()
	log := dir + "/data/run/audit.log"
	var diag bytes.Buffer
	paths := []string{"a\nb", "<x>&\u2028", "back\\slash"}
	reportProjects(log, "add", paths, true, &diag)
	reportProjects(log, "remove", paths[:1], false, &diag)
	b, err := os.ReadFile(log)
	if err != nil || bytes.Count(b, []byte("\n")) != 4 || !strings.Contains(string(b), ` | one-shot-project | "a\nb" | ONE_SHOT_PROJECT_ADD | interactive | `) || !strings.Contains(string(b), "\"<x>&\u2028\"") || !strings.Contains(string(b), "ONE_SHOT_PROJECT_REMOVE | non-tty | ") || !strings.Contains(diag.String(), `project taken off the one-shot route: "a\nb"`) {
		t.Fatal(string(b), diag.String(), err)
	}
	reportProjects(dir, "add", paths[:1], false, &diag)
	if !strings.Contains(diag.String(), "change stands") {
		t.Fatal(diag.String())
	}
}

func TestScriptReview(t *testing.T) {
	dir := t.TempDir()
	r := roots.Roots{Config: dir}
	if err := os.Mkdir(dir+"/run", 0700); err != nil {
		t.Fatal(err)
	}
	file := dir + "/run/scripts-allow.json"
	initial := `{"packages":{"peer":{}}}`
	doc := `{"name":"@p/pkg","version":"1.0.0","scripts":{"postinstall":"node build","test":"ignored"},"dist":{"integrity":"sha512-first"}}`
	policy := dir + "/run/private-registries.json"
	private := []byte(`{"schema":"safe-private-registries/2","registries":{"local":{"ecosystem":"npm","origin":"https://other.example.test/npm","namespace":["@p/*"]}}}`)
	for _, tc := range []struct {
		label, status string
		code          int
		answers       string
		want, fetches int
	}{
		{"ok", "removable", 0, "y\n", 0, 1},
		{"decline", "removable", 0, "no\n", 1, 1},
		{"partial", "removable", 0, "y", 1, 1},
		{"nul", "removable", 0, "y\x00\n", 1, 1},
		{"broken terminal", "removable", 0, "y\n", 1, 1},
		{"BLOCK", "unknown", 20, "n\n", 1, 0},
		{"BLOCK needs two answers", "review-urgent", 20, "y\n", 1, 1},
		{"finding", "keep", 10, "y\ny\n", 0, 1},
		{"decline finding", "keep", 10, "n\ny\n", 1, 0},
		{"inconclusive", "inconclusive", 10, "n\n", 1, 0},
		{"infra", "infra", 10, "Y\n", 0, 1},
		{"timeout", "unknown", 124, "y\n", 0, 1},
		{"missing", "missing", 127, "y\n", 0, 1},
		{"private", "removable", 0, "y\n", 1, 0},
		{"changed policy", "removable", 0, "y\n", 1, 1},
		{"fetch error", "removable", 0, "y\n", 1, 1},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if err := os.WriteFile(file, []byte(initial), 0600); err != nil {
				t.Fatal(err)
			}
			pin := func() {
				if err := os.WriteFile(policy, private, 0600); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(policy) })
			}
			if tc.label == "private" {
				pin()
			}
			audit := func(_ roots.Roots, spec string, deadline time.Duration) (string, int) {
				if tc.label == "private" || spec != "@p/pkg@1.0.0" || deadline != 123*time.Second {
					t.Fatal(spec, deadline)
				}
				return tc.status, tc.code
			}
			calls := 0
			fetch := func(_ roots.Roots, name, v string) ([]byte, error) {
				calls++
				if name != "@p/pkg" || v != "1.0.0" {
					t.Fatal(name, v)
				}
				if tc.label == "changed policy" {
					pin()
				}
				if tc.label == "fetch error" {
					return []byte(doc), io.ErrUnexpectedEOF
				}
				return []byte(doc), nil
			}
			var buf bytes.Buffer
			var display io.Writer = &buf
			if tc.label == "broken terminal" {
				display = brokenGateOutput{}
			}
			rc := reviewScripts(r, []string{"@P/PKG@1.0.0", "--ecosystem=go", "--ecosystem", "npm"}, strings.NewReader(tc.answers), display, 123*time.Second, audit, fetch)
			if rc != tc.want || calls != tc.fetches {
				t.Fatal(rc, calls, buf.String())
			}
			data, err := os.ReadFile(file)
			if err != nil || (rc != 0 && string(data) != initial) {
				t.Fatal(err, string(data))
			}
			if rc == 0 && (!strings.Contains(buf.String(), "postinstall: node build") || strings.Contains(buf.String(), "ignored") || !bytes.Contains(data, []byte("sha512-first")) || !bytes.Contains(data, []byte(`"peer"`))) {
				t.Fatal(buf.String(), string(data))
			}
		})
	}
}

func TestScriptStoreWrites(t *testing.T) {
	file := t.TempDir() + "/scripts-allow.json"
	write := func(data string) {
		if err := os.WriteFile(file, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	contents := func() string {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	for _, tc := range []struct{ raw, want string }{
		{"{", "cannot update scripts-allow"},
		{`{"packages":{}}`, "invalid package name"},
	} {
		write(tc.raw)
		var message bytes.Buffer
		if writeScripts(file, "legacy!", nil, &message) != 1 || !strings.Contains(message.String(), tc.want) || contents() != tc.raw {
			t.Fatal(message.String())
		}
	}
	big := strings.Repeat("x", 160000)
	addWithLog := func(name string, log io.Writer) int {
		return writeScripts(file, name, &runstore.ScriptGrant{Version: "1.2.3-beta+build", SHA: "sha512-first", Ecosystem: "npm", Scripts: json.RawMessage(`{"install":"` + big + `"}`)}, log)
	}
	add := func(name string) int { return addWithLog(name, io.Discard) }
	for _, bad := range []string{"{", "{}", `{"packages":[]}`, `{"packages":{}} {}`, `{"packages":{"pkg":"legacy"}}`} {
		write(bad)
		if add("a") != 1 || contents() != bad {
			t.Fatal(bad)
		}
	}
	write(`{"extra":7,"packages":{"Z":{},"z":{"note":3},"other":{"added":"old"}}}`)
	if add("@org/item") != 0 || add("end") != 0 || add("z") != 0 || writeScripts(file, "Z", nil, io.Discard) != 0 || writeScripts(file, " OTHER ", nil, io.Discard) != 0 {
		t.Fatal("edit")
	}
	raw := contents()
	if !strings.Contains(raw, big) || !strings.Contains(raw, `"extra": 7`) || strings.Index(raw, `"z":`) > strings.Index(raw, `"@org/item":`) {
		t.Fatal("snapshot or order")
	}
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		wg.Go(func() {
			var log bytes.Buffer
			if addWithLog(name, &log) != 0 {
				t.Errorf("add %s: %s", name, log.String())
			}
		})
	}
	var log bytes.Buffer
	if writeScripts(file, "end", nil, &log) != 0 {
		t.Errorf("remove end: %s", log.String())
	}
	wg.Wait()
	var store struct {
		Packages map[string]runstore.ScriptGrant
	}
	if json.Unmarshal([]byte(contents()), &store) != nil || len(store.Packages) != 10 || store.Packages["end"].Version != "" {
		t.Fatal("lost update")
	}
}

func TestScriptReviewOptions(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"foo@1.2.3", "--ecosystem"}, "--ecosystem requires a value"},
		{[]string{"foo@1.2.3", "--ecosystem", "python"}, "only --ecosystem npm"},
		{[]string{"foo@1.2.3", "--accept-block"}, "unknown flag"},
		{[]string{"foo@1.2.3", "--yes"}, "unknown flag"},
		{[]string{"foo@^1.0.0"}, "exact version"},
		{[]string{"Not/A,Npm?Name@1.0.0"}, "invalid package name"},
	} {
		var buf bytes.Buffer
		if rc := reviewScripts(roots.Roots{}, tc.args, nil, &buf, 90*time.Second, nil, nil); rc != 1 || !strings.Contains(buf.String(), tc.want) {
			t.Fatal(tc, rc, buf.String())
		}
	}
}

func TestScriptFollowedRegistry(t *testing.T) {
	r := roots.Roots{Config: t.TempDir()}
	dir := r.Config + "/run"
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(dir+"/"+name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const signer = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	write("private-follow-state.json", `{"origins":{"peer":{"accepted":"2026-10-10T10:00:00Z","signer":"`+signer+`","registries":{"p":{"ecosystem":"npm","origin":"https://other.example.test/npm","namespace":["@p/*"]}}}}}`)
	const invalid = `{"follow":{"signers":["typo"]}}`
	const unpinned = `{"follow":{"signers":[]}}`
	for _, tc := range []struct {
		name, config    string
		audits, fetches int
	}{
		{"pinned", `{"follow":{"signers":["` + signer + `"]}}`, 0, 0},
		{"bad fingerprint", invalid, 0, 0},
		{"bad shape", `{"follow":{"signers":"oops"}}`, 0, 0},
		{"broken JSON", `{"follow":`, 0, 0},
		{"duplicate", `{"follow":{"signers":["` + signer + `"],"sign\u0065rs":[]}}`, 0, 0},
		{"changed during audit", unpinned, 1, 0},
		{"changed during review", unpinned, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			write("config.json", tc.config)
			const initial = `{"packages":{}}`
			write("scripts-allow.json", initial)
			audits, fetches := 0, 0
			audit := func(roots.Roots, string, time.Duration) (string, int) {
				audits++
				if tc.name == "changed during audit" {
					write("config.json", invalid)
				}
				return "removable", 0
			}
			fetch := func(roots.Roots, string, string) ([]byte, error) {
				fetches++
				if tc.name == "changed during review" {
					write("config.json", invalid)
				}
				return []byte(`{"name":"@p/pkg","version":"1.0.0","dist":{"integrity":"sha512-test"}}`), nil
			}
			var buf bytes.Buffer
			rc := reviewScripts(r, []string{"@p/pkg@1.0.0"}, strings.NewReader("y\n"), &buf, 90*time.Second, audit, fetch)
			if rc != 1 || audits != tc.audits || fetches != tc.fetches || !strings.Contains(buf.String(), "private-registry trust") {
				t.Errorf("rc=%d audits=%d fetches=%d", rc, audits, fetches)
			}
			if data, err := os.ReadFile(dir + "/scripts-allow.json"); err != nil || string(data) != initial {
				t.Error("grant store changed")
			}
		})
	}
}

func TestCheckRunChange(t *testing.T) {
	for _, tc := range []struct {
		family, verb string
		operator     bool
	}{
		{"block", "add", false}, {"block", "remove", false}, {"block", "import", false},
		{"host-allow", "add", true}, {"host-allow", "update", true}, {"host-allow", "remove", false},
		{"scripts-allow", "add", true}, {"scripts-allow", "remove", false},
		{"one-shot-project", "add", true}, {"one-shot-project", "remove", true},
		{"private-registry", "add", true}, {"private-registry", "remove", true}, {"private-registry", "forget-origin", true},
	} {
		t.Run(tc.family+"/"+tc.verb, func(t *testing.T) {
			check := func(body, code string) {
				t.Helper()
				var out, diag bytes.Buffer
				rc := run([]string{"run-change-check", tc.family, tc.verb}, strings.NewReader(body), &out, &diag)
				wantRC, want := 3, ""
				if code != "" {
					wantRC = 0
					want = strings.Join([]string{"run-change-check/1", tc.family, tc.verb, code, "end", ""}, "\x00")
				}
				if rc != wantRC || out.String() != want || diag.Len() != 0 {
					t.Fatalf("rc=%d out=%q diag=%q for %q", rc, out.String(), diag.String(), body)
				}
			}
			frame := func(code string) string {
				return strings.Join([]string{"run-change/2", tc.family, tc.verb, code, "end", "rc=0", "end", ""}, "\x00")
			}
			for _, code := range []string{"0", "1", "4", "102", "100", "00", "-1", ""} {
				want := ""
				if code == "0" || code == "1" || (code == "4" && tc.family == "one-shot-project") || (code == "102" && tc.operator) {
					want = code
				}
				check(frame(code), want)
			}
			good := frame("0")
			for _, bad := range []string{"", good[:len(good)-1], good + good, strings.Replace(good, "/2", "/1", 1),
				strings.Replace(good, tc.family, "other", 1), strings.Replace(good, "\x00"+tc.verb+"\x00", "\x00list\x00", 1),
				strings.Replace(good, "end", "private-marker", 1), strings.Replace(good, "rc=0", "rc=3", 1)} {
				check(bad, "")
			}
		})
	}
	for _, args := range [][]string{nil, {"block"}, {"unknown", "add"}, {"block", "update"}, {"host-allow", "list"}, {"one-shot-project", "add", "extra"}} {
		if rc := checkRunChange(args, nil, io.Discard); rc != 2 {
			t.Fatal(args, rc)
		}
	}
}

func TestCheckedChangeWriter(t *testing.T) {
	home := t.TempDir()
	useRoots(t, home)
	for _, context := range []string{"interactive", "non-tty"} {
		var reply, diag bytes.Buffer
		input := strings.NewReader("caller")
		rc := run([]string{"run-change", "scripts-allow", "add", "checked-" + context, "90", "pkg@1.2.3"}, input, &reply, &diag)
		if rc != 0 || reply.String() != "run-change/2\x00scripts-allow\x00add\x00102\x00end\x00" || input.Len() != 6 || !strings.Contains(diag.String(), "operator terminal") {
			t.Fatal(context, rc, reply.String(), diag.String())
		}
	}
	if rc := runChange([]string{"block", "add", "checked-", "90", "pkg"}, nil, io.Discard, io.Discard); rc != 2 {
		t.Fatal(rc)
	}
	if entries, err := os.ReadDir(home); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
}
