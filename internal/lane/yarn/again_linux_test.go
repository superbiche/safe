package yarn

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	left := lane.Pick{Name: "left", Version: "1.2.0", Direct: true}
	for _, tc := range []struct {
		line, want string
		pick       lane.Pick
	}{
		{"add -D left@2.0.0", "yarn add -D left@1.2.0", left},
		{"up left right", "yarn up right left@1.2.0", left},
		{"install", "yarn up left@1.2.0", left},
		{"install --mode=update-lockfile", "yarn up --mode=update-lockfile left@1.2.0", left},
		{"install", "yarn up l@npm:left@1.2.0", lane.Pick{Name: "left", Alias: "l", Version: "1.2.0", Direct: true}},
		{"install", "", lane.Pick{Name: "deep", Version: "1.0.0"}},
	} {
		args := strings.Fields(tc.line)
		c := &command{args: args, line: readLine(args)}
		if got := strings.Join(c.Again(nil, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("yarn %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}
