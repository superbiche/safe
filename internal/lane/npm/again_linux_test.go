package npm

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	left := lane.Pick{Name: "left", Version: "1.2.0", Direct: true}
	for _, tc := range []struct {
		line, want string
		picks      []lane.Pick
	}{
		{"install left@2.0.0 right@1.0.0 -D", "npm install right@1.0.0 -D left@1.2.0", []lane.Pick{left}},
		{"i left@2.0.0 -w packages/a", "npm i -w packages/a left@1.2.0", []lane.Pick{left}},
		{"install --package-lock-only", "npm install --package-lock-only left@1.2.0", []lane.Pick{left}},
		{"update --omit=dev", "npm install --omit=dev left@1.2.0", []lane.Pick{left}},
		{"ci", "npm install -w packages/a left@1.2.0", []lane.Pick{{Name: "left", Version: "1.2.0", Direct: true, Dir: "packages/a"}}},
		{"install", "npm install l@npm:left@1.2.0", []lane.Pick{{Name: "left", Alias: "l", Version: "1.2.0", Direct: true}}},
		{"install left@2.0.0", "", []lane.Pick{left, {Name: "deep", Version: "1.0.0"}}},
	} {
		c, r, _ := newCommand(t, tc.line)
		if stop := c.parse(r); stop != nil {
			t.Fatalf("%s: %s", tc.line, stop.Stake)
		}
		if got := strings.Join(c.Again(r, tc.picks), " "); got != tc.want {
			t.Errorf("npm %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
	// A translated @latest argument is replaced in c.args by the proposed exact version.
	c, r, _ := newCommand(t, "install left@latest -D")
	if stop := c.parse(r); stop != nil {
		t.Fatalf("parse: %s", stop.Stake)
	}
	c.origSpecs = []string{"left@latest"}
	c.specs[0] = "left@2.0.0"
	if got := strings.Join(c.Again(r, []lane.Pick{left}), " "); got != "npm install -D left@1.2.0" {
		t.Errorf("translated Again: got %q, want %q", got, "npm install -D left@1.2.0")
	}
}
