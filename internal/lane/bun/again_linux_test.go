package bun

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	left := lane.Pick{Name: "left", Version: "1.2.0", Direct: true}
	for _, tc := range []struct {
		line, within, want string
		pick               lane.Pick
	}{
		{"add -d left@2.0.0", "", "bun add -d left@1.2.0", left},
		{"install left right", "", "bun install right left@1.2.0", left},
		{"install", "", "bun add left@1.2.0", left},
		{"update left", "", "bun add left@1.2.0", left},
		{"install --lockfile-only", "", "bun add --lockfile-only left@1.2.0", left},
		{"install", "", "bun add l@npm:left@1.2.0", lane.Pick{Name: "left", Alias: "l", Version: "1.2.0", Direct: true}},
		{"install", "", "bun add --cwd=packages/a left@1.2.0", lane.Pick{Name: "left", Dir: "packages/a", Version: "1.2.0", Direct: true}},
		{"install", "packages/b", "bun add --cwd=../a left@1.2.0", lane.Pick{Name: "left", Dir: "packages/a", Version: "1.2.0", Direct: true}},
		{"install", "", "", lane.Pick{Name: "deep", Version: "1.0.0"}},
	} {
		args := strings.Fields(tc.line)
		c := &command{args: args, line: parse(args), within: tc.within}
		if got := strings.Join(c.Again(nil, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("bun %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}
