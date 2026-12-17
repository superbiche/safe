package runstore

import (
	"strings"
	"testing"
)

func TestHostAdd(t *testing.T) {
	const empty = `{"packages":{}}`
	const pinned = `{"packages":{"@org/pkg":{"version":"1.0.0","followed_from":"peer","block_override":{},"reason":"old"}}}`
	for _, eco := range []string{"npm", "bun", "py", "python", "uv", "pipx"} {
		spec, key := "@Org/PKG@2.0.0", "@org/pkg"
		if canonicalEcosystem(eco) == "python" {
			spec, key = "My_pkg@1!2.0", "My_pkg"
		}
		u, err := ReviewHostAdd([]byte(empty), spec, eco)
		if err != nil || u.Name != key || u.Ecosystem != eco {
			t.Fatal(u, err)
		}
		if _, err := u.Apply([]byte(empty), "sha", "2026-03-01", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range [][2]string{{"pkg", "npm"}, {"pkg@1.2.3", "go"}, {"@scope/p@1.2.3", "python"}, {"pkg@1.x", "npm"}, {"pkg@1.2.3?x", "npm"}, {"p@2@1.2.3", "npm"}, {" pkg@1.2.3", "npm"}, {"pkg@^2", "py"}} {
		if _, err := ReviewHostAdd([]byte(empty), tc[0], tc[1]); err == nil {
			t.Fatal(tc)
		}
	}
	for _, raw := range []string{empty, pinned} {
		u, err := ReviewHostAdd([]byte(raw), "@Org/pkg@2.0.0", "npm")
		if err != nil {
			t.Fatal(err)
		}
		for _, other := range []string{empty, pinned, strings.Replace(pinned, "old", "changed", 1)} {
			if raw == other {
				continue
			}
			if _, err := u.Apply([]byte(other), "sha", "2026-03-01", nil); err == nil {
				t.Fatal("overwrote peer", other)
			}
		}
		edit, err := u.Apply([]byte(raw), "sha", "2026-03-01", []string{"GHSA-1", "CVE-2"})
		if err != nil || string(edit.Document["packages"]) != `{"@org/pkg":{"version":"2.0.0","sha":"sha","ecosystem":"npm","added":"2026-03-01","block_override":{"advisories":["GHSA-1","CVE-2"],"accepted":"2026-03-01"}}}` {
			t.Fatal(edit, err)
		}
	}
}

func TestBlockingAdvisories(t *testing.T) {
	good := `{"package":"my-pkg","ecosystem":"python","verdict":"BLOCK","resolved_versions":["1!2.0"],"block":{"class":"advisory","advisories":["CVE-123","GHSA-ab"]}}`
	read := func(s string) ([]string, error) { return BlockingAdvisories([]byte(s), "python", "My_Pkg", "1!2.0") }
	if ids, err := read(good); err != nil || strings.Join(ids, ",") != "CVE-123,GHSA-ab" {
		t.Fatal(ids, err)
	}
	for _, change := range [][2]string{{"my-pkg", "other"}, {"python", "npm"}, {"BLOCK", "GO"}, {"1!2.0", "2.0"}, {"1!2.0", `1!2.0","2.0`}, {"advisory", "malware"}, {"advisory", "blocklist"}, {"advisory", "socket"}, {"CVE-123", "MAL-123"}, {"CVE-123", `CVE-123\n`}, {`"CVE-123","GHSA-ab"`, ""}, {`"CVE-123"`, "null"}, {`"class":`, `"class":"malware","cl\u0061ss":`}, {`"package":`, `"package":"other","package":`}, {"}}", "}} {}"}} {
		s := strings.Replace(good, change[0], change[1], 1)
		if _, err := read(s); err == nil {
			t.Fatal(s)
		}
	}
}
