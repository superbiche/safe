package pnpm

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	left := lane.Pick{Name: "left", Version: "1.2.0", Direct: true}
	for _, tc := range []struct {
		line, want, within string
		members            []string
		pick               lane.Pick
	}{
		{line: "add -D left@2.0.0 right@1.0.0", want: "pnpm add -D right@1.0.0 left@1.2.0", pick: left},
		{line: "update left", want: "pnpm update left@1.2.0", pick: left},
		{line: "install", want: "pnpm add left@1.2.0", pick: left},
		{line: "update --lockfile-only", want: "pnpm add --lockfile-only left@1.2.0", pick: left},
		{line: "install", want: "pnpm add --workspace-root left@1.2.0", members: []string{"packages/a"}, pick: left},
		{line: "install", want: "pnpm add --filter=./packages/a left@1.2.0", members: []string{"packages/a"}, pick: lane.Pick{Name: "left", Version: "1.2.0", Direct: true, Dir: "packages/a"}},
		{line: "install", want: "pnpm add left@1.2.0", within: "packages/a", members: []string{"packages/a"}, pick: lane.Pick{Name: "left", Version: "1.2.0", Direct: true, Dir: "packages/a"}},
		{line: "install", want: "", pick: lane.Pick{Name: "deep", Version: "1.0.0"}},
	} {
		args := strings.Fields(tc.line)
		c := &command{args: args, line: parse(args), within: tc.within, members: tc.members}
		if got := strings.Join(c.Again(&lane.Run{}, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("pnpm %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}
