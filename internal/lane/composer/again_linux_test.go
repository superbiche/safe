package composer

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	manifest := t.TempDir() + "/composer.json"
	if err := os.WriteFile(manifest, []byte(`{"require":{"a/left":"^1"},"require-dev":{"a/dev":"^1"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	left := lane.Pick{Name: "a/left", Version: "1.2.0", Direct: true}
	for _, tc := range []struct {
		line, want string
		pick       lane.Pick
	}{
		{"require a/left:2.0.0 a/right:1.0.0", "composer require a/left:1.2.0 a/right:1.0.0", left},
		{"update", "composer update a/left:1.2.0 --with-dependencies", left},
		{"update", "composer update a/deep:1.0.0 --with-dependencies", lane.Pick{Name: "a/deep", Version: "1.0.0"}},
		{"update", "composer require a/left:2.1.0", lane.Pick{Name: "a/left", Version: "2.1.0", Direct: true, CrossesMajor: true}},
		{"update", "composer require a/dev:2.1.0 --dev", lane.Pick{Name: "a/dev", Version: "2.1.0", Direct: true, CrossesMajor: true}},
		{"update", "", lane.Pick{Name: "a/deep", Version: "2.0.0", CrossesMajor: true}},
	} {
		args := strings.Fields(tc.line)
		c := &command{args: args, line: readLine(args)}
		if got := strings.Join(c.Again(&lane.Run{Plan: lane.Plan{Manifest: manifest}}, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("composer %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestSuggestedUpdateNamesEveryExactFix(t *testing.T) {
	c := &command{line: readLine([]string{"update", "a/left"})}
	picks := []lane.Pick{{Name: "a/left", Version: "1.2.0", Direct: true}, {Name: "a/deep", Version: "2.1.3"}}
	argv := c.Again(&lane.Run{}, picks)
	named := readLine(argv[1:]).named()
	if len(named) != len(picks) {
		t.Fatalf("suggestion %q named %v", argv, named)
	}
	for i, root := range named {
		if root.Name != picks[i].Name || root.Version != picks[i].Version {
			t.Errorf("suggestion %q lost the exact version for %s", argv, picks[i].Name)
		}
	}
}
