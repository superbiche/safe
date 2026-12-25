package pkgaudit

import (
	"strings"
	"testing"
)

func TestExactVersion(t *testing.T) {
	long := func(n int) string { return "1.0.0-" + strings.Repeat("a", n) }
	for ecosystem, versions := range map[string]map[string]bool{
		"npm": {
			"1.0.0": true, "1.0.0-alpha.1": true, "1.0.0-0": true, "1.0.0+build.1": true, "v1.0.0-rc.1+meta.2": true,
			"1.0.0-01": false, "01.0.0": false, "1.0.0-alpha..1": false, "1.0.0-.alpha": false, "1.0.0-alpha.": false, "0e0.0.0": false,
			// npm reads a number it cannot hold, and a longer text, as a tag. It
			// counts the "v".
			"9007199254740991.0.0": true, "9007199254740992.0.0": false,
			"v" + long(249): true, "v" + long(250): false,
			"1.0.0\n": false, "": false, "latest": false,
		},
		"go":     {"v1.2.3": true, "1.2.3": false, "v1.2.3\n": false},
		"python": {"2.4.1+cu121": true, "1.0rc1.post2.dev3": true, "1.0\n": false, "1.0+a\n": false, "==1.0": false},
		"rust":   {"1.2.3": true, "1.2": false, "1.2.3\n": false},
		"java":   {"1.2": true, "1.2\n": false, "1": false},
	} {
		for version, want := range versions {
			if got := exactVersion(ecosystem, version); got != want {
				t.Errorf("%s %q = %v", ecosystem, version, got)
			}
		}
	}
}

func TestVersionsAreOrderedAsSemVerDoes(t *testing.T) {
	ordered := []string{
		"0e0.0.0", "0.0.1", "1.0.0-1", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-alpha.beta",
		"1.0.0-beta", "1.0.0", "1.0.1", "1.2.0", "1.10.0", "123456789012345678901.0.0",
	}
	for i := range ordered[1:] {
		if compareVersions(ordered[i], ordered[i+1]) >= 0 || compareVersions(ordered[i+1], ordered[i]) <= 0 {
			t.Errorf("%s is not before %s", ordered[i], ordered[i+1])
		}
	}
	if compareVersions("v1.0.0+a", "1.0.0+b") != 0 {
		t.Error("a build is a part of the order")
	}
}

func TestRangesOfNpm(t *testing.T) {
	p := packument{
		Tags: map[string]any{"latest": "2.1.4", "next": "3.0.0-rc.1"},
		Versions: map[string]any{
			"0.0.3": nil, "0.2.0": nil, "0.2.9": nil, "0.3.0": nil, "1.0.0": nil, "1.4.2": nil, "1.4.10": nil, "2.1.4": nil, "2.2.0": nil,
			"3.0.0-rc.1": nil, "9007199254740992.0.0": nil, "1.4.11 ": nil,
		},
	}
	for text, want := range map[string]string{
		"*": "2.1.4", "": "2.1.4", "^1.0.0": "1.4.10", "~1.4": "1.4.10", "1.x": "1.4.10", "1": "1.4.10", "=1.4.2": "1.4.2",
		"^0.2.0": "0.2.9", "^0.0.3": "0.0.3", "~0.2": "0.2.9", ">1.4.2 <2": "1.4.10", ">2.1.4": "2.2.0", "1.0.0 - 1.4.2": "1.4.2",
		"<=1.4": "1.4.10", ">=0.2 <0.3": "0.2.9", "^2": "2.1.4", ">=9": "",
	} {
		bounds, ok := npmRange(text)
		if got := p.pick(bounds); !ok || got != want {
			t.Errorf("%q = %q (%v), want %q", text, got, ok, want)
		}
	}
	for _, text := range []string{
		"1 || 2", "git+ssh://x", "npm:other@1", "file:../x", "1.2.3.4", "^a", ">=1.0.0-rc.1.2",
		"<=1.0.1a", "<=1.0.1-a", "^1.0.0-alpha", "1.0.0 - 1.0.1-a", "<=01.0.0", "1.2.", "1.x.0", "1.0.0+build",
	} {
		if _, ok := npmRange(text); ok {
			t.Errorf("%q was taken for a range", text)
		}
	}
	preLatest := packument{
		Tags:     map[string]any{"latest": "1.0.1-a"},
		Versions: map[string]any{"1.0.0": nil, "1.0.1-a": nil, "2.0.0": nil},
	}
	if bounds, ok := npmRange("<=2.0.0"); !ok || preLatest.pick(bounds) != "2.0.0" {
		t.Errorf("range picked prerelease latest: %q (%v)", preLatest.pick(bounds), ok)
	}
}

func TestPrereleaseAndLooseNpmRangesStayUnresolved(t *testing.T) {
	d := newDesk(t)
	d.answers["https://registry.npmjs.org/left"] = `{"dist-tags":{"latest":"2.0.0"},"versions":{"0.9.0":{},"1.0.0":{},"1.0.1-a":{},"2.0.0":{}}}`
	d.answers["left@1.0.1-a"] = `{"vulns":[{"id":"MAL-2026-9999"}]}`
	for _, spec := range []string{"left@<=1.0.1a", "left@<=1.0.1-a"} {
		code, errOut := d.gateNpm(spec)
		if code != exitWarn || !strings.Contains(errOut, "pin an exact version") {
			t.Errorf("%s: exit %d, want %d\n%s", spec, code, exitWarn, errOut)
		}
	}
}
