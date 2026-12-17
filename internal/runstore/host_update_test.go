package runstore

import (
	"errors"
	"strings"
	"testing"
)

func TestHostUpdate(t *testing.T) {
	const raw = `{"packages":{"Legacy":{"version":"1.0.0","ecosystem":"bun","followed_from":"peer","reason":"old","block_override":{}},"legacy":{"version":"2.0.0"}}}`
	u, err := ReviewHostUpdate([]byte(raw), "Legacy@3.0.0-beta.1+build")
	if err != nil || u.Previous != "1.0.0" || u.Registry != "npm" || u.Ecosystem != "bun" || u.Name != "Legacy" {
		t.Fatal(u, err)
	}
	for _, field := range []string{"integrity", "shasum"} {
		good := `{"name":"legacy","version":"3.0.0-beta.1+build","dist":{"` + field + `":"sha512-pkg"}}`
		if sha, err := RegistryIntegrity(u.Registry, u.Name, u.Version, []byte(good)); err != nil || sha != "sha512-pkg" {
			t.Fatal(sha, err)
		}
		for _, bad := range []string{good + good, strings.Replace(good, "legacy", "wrong", 1), strings.Replace(good, "3.0", "4.0", 1), strings.Replace(good, "sha512-pkg", "bad sha", 1), strings.Replace(good, "sha512-pkg", "", 1), strings.Replace(good, `"dist"`, `"dist":{},"dist"`, 1)} {
			if _, err := RegistryIntegrity(u.Registry, u.Name, u.Version, []byte(bad)); err == nil {
				t.Fatal(bad)
			}
		}
	}
	peer := strings.Replace(raw, "2.0.0", "2.0.1", 1)
	edit, err := u.Apply([]byte(peer), "sha512-pkg", "2026-03-01", nil)
	if err != nil || string(edit.Document["packages"]) != `{"Legacy":{"version":"3.0.0-beta.1+build","sha":"sha512-pkg","ecosystem":"bun","added":"2026-03-01"},"legacy":{"version":"2.0.1"}}` {
		t.Fatal(edit, err)
	}
	for _, changed := range []string{strings.Replace(raw, "peer", "another", 1), strings.Replace(raw, "1.0.0", "1.1.0", 1), `{"packages":{}}`} {
		if _, err := u.Apply([]byte(changed), "sha512-pkg", "2026-03-01", nil); err == nil {
			t.Fatal("overwrote peer", changed)
		}
	}
	u, err = ReviewHostUpdate([]byte(raw), "LEGACY@3.0.0")
	if err != nil || u.Name != "legacy" || u.Previous != "2.0.0" || u.Ecosystem != "npm" {
		t.Fatal(u, err)
	}
}

func TestPythonUpdate(t *testing.T) {
	for _, eco := range []string{"python", "py", "uv", "pipx"} {
		u, err := ReviewHostUpdate([]byte(`{"packages":{"My_Pkg":{"version":"1.0","ecosystem":"`+eco+`"}}}`), "My_Pkg@1!2.0")
		if err != nil || u.Registry != "python" || u.Ecosystem != eco {
			t.Fatal(u, err)
		}
		good := `{"info":{"name":"my-pkg","version":"1!2.0"},"urls":[{"digests":{"sha256":"abc"}},{"digests":{"sha256":"xyz"}}]}`
		if sha, err := RegistryIntegrity(u.Registry, u.Name, u.Version, []byte(good)); err != nil || sha != "sha256-abc" {
			t.Fatal(sha, err)
		}
		for _, bad := range []string{
			strings.Replace(good, `"name":`, `"name":"other","na\u006de":`, 1),
			strings.Replace(good, `"version":`, `"version":"0","version":`, 1),
			strings.Replace(good, `"sha256":`, `"sha256":"other","sha256":`, 1),
			good + "{}", strings.Replace(good, "1!", "2!", 1), strings.Replace(good, "my-pkg", "my.other", 1), strings.Replace(good, "abc", `a\nb`, 1), strings.Replace(good, "sha256", "md5", 1), strings.Replace(good, "urls", "missing", 1)} {
			if _, err := RegistryIntegrity(u.Registry, u.Name, u.Version, []byte(bad)); err == nil {
				t.Fatal(bad)
			}
		}
	}
}

func TestHostUpdateRefusals(t *testing.T) {
	raw := []byte(`{"packages":{"@org/tool":{"version":"1.2.3"}}}`)
	if _, err := ReviewHostUpdate(raw, "new@1.2.3"); !errors.Is(err, ErrHostMissing) {
		t.Fatal(err)
	}
	for _, spec := range []string{"@org/tool", "@org/tool@", "@org/tool@latest", "@org/tool@1.x", "@org/tool@^1.0.0", "@org/tool@1.2.3?x", "@org/tool@1.2.3\n", "@org/tool@1@1.2.3", "@org/tool@1.2.3/../other", "@org/tool @1.2.3"} {
		if _, err := ReviewHostUpdate(raw, spec); err == nil {
			t.Fatal(spec)
		}
	}
	for _, bad := range []string{`{`, `{"packages":{"p":{"version":"1","version":"2"}}}`, `{"packages":{"p":{"version":"1\u001b"}}}`, `{"packages":{"p":{"version":"1","ecosystem":"go"}}}`} {
		if _, err := ReviewHostUpdate([]byte(bad), "p@1.2.3"); err == nil {
			t.Fatal(bad)
		}
	}
}
