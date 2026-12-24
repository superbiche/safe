package projectlane

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/privtrust"
)

func TestTheRegistriesOfAnotherManagerFollowTheSameRules(t *testing.T) {
	view := privView(t, map[string]privtrust.Registry{"acme": {Ecosystem: "npm", Origin: "https://npm.acme.example", Namespace: []string{"@acme/*"}}}, nil, nil)
	names := []string{"left", "@acme/x", "@other/y"}
	for _, c := range []struct {
		what   string
		scoped map[string]string
		want   []string
		exit   int
	}{
		{"the registered origin", map[string]string{"@acme": "https://npm.acme.example/npm/"}, nil, 0},
		{"no mapping", nil, []string{"yarn maps @acme to the default public registry"}, ExitBlock},
		{"another origin", map[string]string{"@acme": "https://evil.example/"}, []string{"yarn maps @acme to https://evil.example/"}, ExitBlock},
		{"a registry safe does not know", map[string]string{"@acme": "https://npm.acme.example/", "@other": "https://r.example/"}, []string{"@other/y resolves through a registry other than"}, 0},
	} {
		refusals := CheckRegistries("yarn", Registries{Default: CanonicalRegistry, Scoped: c.scoped}, names, view)
		if len(refusals) != len(c.want) {
			t.Errorf("%s: %+v", c.what, refusals)
			continue
		}
		for i, want := range c.want {
			if !strings.Contains(refusals[i].Reason, want) || refusals[i].Exit != c.exit {
				t.Errorf("%s: %+v", c.what, refusals[i])
			}
		}
	}
	for scoped, want := range map[string]int{"": 0, "https://evil.example/": 1} {
		registries := Registries{Default: CanonicalRegistry, Scoped: map[string]string{"@acme": scoped}}
		if refusals := CheckRegistries("yarn", registries, []string{"left"}, view); len(refusals) != want {
			t.Errorf("@acme at %q, used by no package: %+v", scoped, refusals)
		}
	}
	registries := Registries{Default: CanonicalRegistry, Scoped: map[string]string{"@acme": "https://npm.acme.example"}}
	if got := registries.Of("@acme/x"); got != "https://npm.acme.example" {
		t.Errorf("@acme/x comes from %s", got)
	}
	if got := registries.Of("left"); got != CanonicalRegistry {
		t.Errorf("left comes from %s", got)
	}
}
