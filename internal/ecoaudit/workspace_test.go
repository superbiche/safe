package ecoaudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func workspaceLock(entry, extras string) string {
	return `{"lockfileVersion":3,"packages":{"packages/ui":` + entry + `,"node_modules/@ws/ui":{"link":true,"resolved":"packages/ui"}` + extras + `}}`
}

func TestWorkspaceDecisions(t *testing.T) {
	const dep = `{"dependencies":{"x":"1"}}`
	const hoist = `,"node_modules/x":{"version":"1"}`
	const peer = `{"peerDependencies":{"x":"1"}}`
	const scoped = `{"devDependencies":{"@ws/x":"1"}}`
	const folded = `{"optionalDependencies":{"x":"1"}}`
	for _, tc := range []struct{ name, entry, extra, manifest, want string }{
		{"hoisted", dep, hoist, dep, covered},
		{"nested", dep, `,"packages/node_modules/x":{"version":"1"}`, dep, covered},
		{"shadow", dep, hoist + `,"packages/ui/node_modules/x":{}`, dep, unresolved},
		{"null-link", dep, `,"node_modules/x":{"version":"1","link":null}`, dep, unresolved},
		{"link-to-link", dep, `,"node_modules/x":{"link":true,"resolved":"lib"},"lib":{"link":true}`, dep, unresolved},
		{"root-link", dep, `,"":{},"node_modules/x":{"link":true,"resolved":""}`, dep, covered},
		{"missing-link-target", dep, `,"":{},"node_modules/x":{"link":true}`, dep, unresolved},
		{"null-link-target", dep, `,"":{},"node_modules/x":{"link":true,"resolved":null}`, dep, unresolved},
		{"local", dep, `,"node_modules/x":{"link":true,"resolved":"lib"},"lib":{}`, dep, covered},
		{"scoped", scoped, `,"node_modules/@ws/x":{"version":"1"}`, scoped, covered},
		{"bad-name", `{"dependencies":{"../x":"1"}}`, "", `{"dependencies":{"../x":"1"}}`, unresolved},
		{"missing", dep, "", dep, unresolved},
		{"peer", peer, "", peer, unresolved},
		{"optional-peer", peer, "", `{"peerDependencies":{"x":"1"},"peerDependenciesMeta":{"x":{"optional":true}}}`, covered},
		{"folded", folded, hoist, `{"dependencies":{"x":"2"},"optionalDependencies":{"x":"1"}}`, covered},
		{"optional", folded, "", folded, unresolved},
		{"stale", dep, hoist, `{"dependencies":{"x":"2"}}`, outOfStep},
		{"deletion", dep, "", "{}", covered},
		{"bundle", dep, hoist, `{"bundledDependencies":["x"]}`, covered},
		{"missing-bundle", dep, hoist, `{"bundleDependencies":["other"]}`, outOfStep},
		{"bad-manifest", dep, hoist, "{", outOfStep},
		{"different-name", `{"name":"old"}`, "", `{"name":"new"}`, outOfStep},
		{"required-peer", peer, "", `{"peerDependencies":{"x":"1"},"peerDependenciesMeta":{"x":{"optional":false}}}`, unresolved},
		{"nearest-empty-version", dep, hoist + `,"packages/ui/node_modules/x":{"version":""}`, dep, unresolved},
		{"nearest-not-a-record", dep, hoist + `,"packages/ui/node_modules/x":"1"`, dep, unresolved},
		// npm takes every value that is not empty, zero or false for a link.
		{"word-link", dep, `,"node_modules/x":{"link":"yes","version":"1","resolved":"lib"},"lib":{"version":"1"}`, dep, unresolved},
		{"false-link", dep, `,"node_modules/x":{"link":false,"version":"1"}`, dep, covered},
		{"link-to-a-word-link", dep, `,"node_modules/x":{"link":true,"resolved":"lib"},"lib":{"link":"yes"}`, dep, unresolved},
		{"link-to-an-installed-package", dep, `,"node_modules/x":{"link":true,"resolved":"node_modules/y"},"node_modules/y":{"version":"1"}`, dep, unresolved},
		{"name-with-a-slash", `{"dependencies":{"a/b":"1"}}`, `,"node_modules/a/b":{"version":"1"}`, `{"dependencies":{"a/b":"1"}}`, unresolved},
		{"name-with-a-backslash", `{"dependencies":{"a\\b":"1"}}`, `,"node_modules/a\\b":{"version":"1"}`, `{"dependencies":{"a\\b":"1"}}`, unresolved},
		{"empty-name", `{"dependencies":{"":"1"}}`, `,"node_modules/":{"version":"1"}`, `{"dependencies":{"":"1"}}`, unresolved},
		{"name-with-a-line-break", `{"dependencies":{"x\n":"1"}}`, `,"node_modules/x\n":{"version":"1"}`, `{"dependencies":{"x\n":"1"}}`, unresolved},
		{"link-member", `{"link":true}`, "", "{}", ""},
		{"word-link-member", `{"link":"yes"}`, "", "{}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := indexLock([]byte(workspaceLock(tc.entry, tc.extra)))
			m := obj(document([]byte(tc.manifest)))
			if got := idx.classify("packages/ui", m, true, true); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if got := idx.classify("packages/UI", m, true, true); got != "" {
				t.Fatal(got)
			}
			if tc.want == covered {
				if idx.classify("packages/ui", m, false, true) != rootNotOK || idx.classify("packages/ui", m, false, false) != rootSelects {
					t.Fatal("root precedence")
				}
			} else if idx.classify("packages/ui", m, false, false) != tc.want {
				t.Fatal("member precedence")
			}
		})
	}
}

func TestRootConfiguration(t *testing.T) {
	for _, key := range []string{"workspaces", "x=y\rworkspace=a", "; WorkSpace =a", "include-workspace-root=true", "workspace[]=a", `"work\u0073pace"=a`, "${KEY}=a"} {
		if !maySelect([]byte(key)) {
			t.Errorf("ignored %q", key)
		}
	}
	if maySelect([]byte("registry=https://workspace.invalid/\nkey=${VALUE}\n")) {
		t.Fatal("inspected values")
	}
}

func TestCoverageBoundaries(t *testing.T) {
	base := t.TempDir()
	write := func(rel, data string) {
		path := filepath.Join(base, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(rel, target string) {
		if err := os.Symlink(target, filepath.Join(base, rel)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(root, status, want string) {
		rows := []Row{{Scanner: "npm-audit", Root: root, Status: "unsupported"}, {Scanner: "npm-audit", Root: "ws", Status: status}, {Scanner: "composer-audit", Root: root, Status: "unsupported"}}
		CoverWorkspaces(base, rows)
		r := rows[0]
		if rows[2].Note != nil || (r.Note == nil) != (want == "") || r.Note != nil && *r.Note != want || (r.Status == "covered") != (want == covered) || (r.CoveredBy == "ws") != (want == covered) {
			t.Fatalf("%s: %+v want %q", root, r, want)
		}
	}
	const member = "ws/packages/ui"
	write(member+"/package.json", "{}")
	lock := workspaceLock("{}", `,"other":{"long":"`+strings.Repeat("a", 150000)+`"}`)
	write("ws/package-lock.json", strings.Replace(lock, "Version\":3", "Version\":2", 1))
	check(member, "ok", covered)
	check(member, "error", rootNotOK)
	check("ws/packages/../packages/ui", "ok", "")
	link("alias", "ws")
	if candidate(base, "alias/packages/ui") {
		t.Fatal("symlinked path")
	}
	link("ws/.npmrc", "missing")
	check(member, "ok", rootSelects)
	if err := os.Remove(base + "/ws/.npmrc"); err != nil {
		t.Fatal(err)
	}
	write("ws/.npmrc/file", "")
	check(member, "ok", rootSelects)
	write("ws/npm-shrinkwrap.json", "{}")
	check(member, "ok", "")
	write("ws/npm-shrinkwrap.json", lock)
	write("ws/packages/package-lock.json", "broken")
	check(member, "ok", "")
	link(member+"/bun.lock", "missing")
	if candidate(base, member) {
		t.Fatal("broken sibling link")
	}
}

func TestLockIndexRequiresLinkedMember(t *testing.T) {
	lock := workspaceLock("{}", "")
	for _, raw := range []string{strings.Replace(lock, ":3", ":1", 1), strings.Replace(lock, ":3", `:"3"`, 1), strings.Replace(lock, "true", "false", 1), lock + lock, "null"} {
		if len(indexLock([]byte(raw)).members) > 0 {
			t.Fatal(raw)
		}
	}
}
