package catalog

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
)

func TestPinsAreBoundToTheVerifiedManifest(t *testing.T) {
	for _, tc := range []string{"ok", "bad-archive", "changed-name", "no-optional", "other-ecosystem", "canceled"} {
		t.Run(tc, func(t *testing.T) {
			f := npmFixture(t)
			manifest := manifestDoc("@openai/codex", "0.9.0", codexTarball, sri(tarballBytes), sha1hex(tarballBytes))
			manifest["optionalDependencies"] = map[string]string{"@openai/codex-linux-x64": "npm:@openai/codex@0.9.0-linux-x64", "another": "4.2.0"}
			req := Request{Ecosystem: "npm", Name: "@openai/codex"}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch tc {
			case "bad-archive":
				f.body(codexTarball, http.StatusOK, []byte("different"))
			case "changed-name":
				manifest["name"] = "other"
			case "no-optional":
				delete(manifest, "optionalDependencies")
			case "other-ecosystem":
				req.Ecosystem = "composer"
			case "canceled":
				cancel()
			}
			f.json(codexPackument+"/0.9.0", manifest)
			got, pins, err := newCollector(f).withOptionals(ctx, req, now, []NPMOptional{{Name: req.Name, As: "@openai/codex-linux-x64"}, {Name: "missing"}})
			if tc == "ok" || tc == "no-optional" {
				want := []string{"0.9.0-linux-x64", ""}
				if tc == "no-optional" {
					want[0] = ""
				}
				if err != nil || got.Version != "0.9.0" || !slices.Equal(pins, want) || !slices.Equal(f.asked, []string{codexPackument, codexPackument + "/0.9.0", codexTarball}) {
					t.Fatal(got, pins, err, f.asked)
				}
			} else if err == nil || len(pins) != 0 || got != (Release{}) {
				t.Fatal(got, pins, err)
			}
			if tc == "bad-archive" && !errors.Is(err, ErrIntegrity) {
				t.Fatal(err)
			}
		})
	}
}

func TestWatchChecksDeclaredPlatformBeforeFetching(t *testing.T) {
	for _, tc := range []struct {
		label, target string
		fields        map[string]any
		allowed       bool
	}{
		{"exact Linux", "linux/amd64", map[string]any{"os": []string{"linux"}, "cpu": []string{"x64"}}, true},
		{"different from collector", "windows/386", map[string]any{"os": "win32", "cpu": []string{"arm64", "ia32"}}, true},
		{"ppc64", "linux/ppc64le", map[string]any{"cpu": "ppc64"}, true},
		{"negation", "darwin/arm64", map[string]any{"os": []string{"!linux", "!win32"}, "cpu": "any"}, true},
		{"wrong OS", "darwin/arm64", map[string]any{"os": "linux"}, false},
		{"wrong CPU", "linux/arm64", map[string]any{"cpu": []string{"x64"}}, false},
		{"explicit denial", "linux/amd64", map[string]any{"cpu": []string{"x64", "!x64"}}, false},
		{"runtime unknown", "linux/amd64", map[string]any{"libc": "musl"}, false},
		{"runtime inapplicable", "darwin/arm64", map[string]any{"libc": "glibc"}, true},
		{"ambiguous", "linux/amd64", map[string]any{"cpu": "x64", "CPU": "arm64"}, false},
		{"malformed", "linux/amd64", map[string]any{"os": 42}, false},
		{"null", "linux/amd64", map[string]any{"cpu": nil}, false},
		{"empty entry", "linux/amd64", map[string]any{"os": []string{"linux", ""}}, false},
		{"null element", "linux/amd64", map[string]any{"cpu": []any{"x64", nil}}, false},
		{"ordinary watch", "", map[string]any{"os": "none", "libc": "musl"}, true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			f := npmFixture(t)
			manifest := manifestDoc(codexName, "0.9.0", codexTarball, sri(tarballBytes), sha1hex(tarballBytes))
			for k, v := range tc.fields {
				manifest[k] = v
			}
			manifest["optionalDependencies"] = map[string]string{"binary": "1.0.0"}
			f.json(codexPackument+"/0.9.0", manifest)
			req := Request{Ecosystem: "npm", Name: codexName, NPMPlatform: tc.target}
			got, pins, err := newCollector(f).withOptionals(t.Context(), req, now, []NPMOptional{{Name: "binary"}})
			if tc.allowed {
				if err != nil || got.Version != "0.9.0" || !slices.Equal(pins, []string{"1.0.0"}) {
					t.Fatal(got, pins, err)
				}
			} else if !errors.Is(err, ErrPlatform) || got != (Release{}) || len(pins) != 0 || slices.Contains(f.asked, codexTarball) {
				t.Fatal(got, pins, err, f.asked)
			}
		})
	}
}
