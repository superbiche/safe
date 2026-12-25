package cargo

import (
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	const manifest = "[package]\nname = \"app\"\n[dependencies]\nfresh = \"1\"\nknown = { version = \"1\" }\nrenamed = { version = \"1\", package = \"other\" }\n[dev-dependencies]\ntester = \"1\"\n"
	known := &lockfile{crates: []crate{{name: "known", version: "1.0.0"}, {name: "deep", version: "1.0.0"}, {name: "twice", version: "1.0.0"}, {name: "twice", version: "2.0.0"}}}
	for _, tc := range []struct {
		line string
		pick lane.Pick
		want string
	}{
		{"add fresh@1.3 --features x -p app", lane.Pick{Name: "fresh", Version: "1.2.0", Direct: true}, "cargo add --features x -p app fresh@=1.2.0"},
		{"+nightly add fresh", lane.Pick{Name: "fresh", Version: "1.2.0", Direct: true}, "cargo +nightly add fresh@=1.2.0"},
		{"add fresh", lane.Pick{Name: "deep", Version: "1.2.0"}, ""},
		{"update", lane.Pick{Name: "known", Version: "1.2.0", Direct: true}, "cargo update known --precise 1.2.0"},
		{"update deep", lane.Pick{Name: "deep", Version: "1.2.0"}, "cargo update deep --precise 1.2.0"},
		{"-C sub build --manifest-path x/Cargo.toml", lane.Pick{Name: "deep", Version: "1.2.0"}, "cargo -C sub update deep --precise 1.2.0 --manifest-path x/Cargo.toml"},
		{"update", lane.Pick{Name: "known", Version: "2.0.0", Direct: true, CrossesMajor: true}, "cargo add known@=2.0.0"},
		{"build", lane.Pick{Name: "fresh", Version: "1.2.0", Direct: true}, "cargo add fresh@=1.2.0"},
		// Which of the two, a dev-dependency and another name: no command says it.
		{"update", lane.Pick{Name: "twice", Version: "1.2.0"}, ""},
		{"build", lane.Pick{Name: "tester", Version: "1.2.0", Direct: true}, ""},
		{"build", lane.Pick{Name: "renamed", Version: "1.2.0", Direct: true}, ""},
	} {
		c := &command{line: readLine(strings.Fields(tc.line)), known: known, project: &project{at: "/app", manifests: map[string][]byte{"/app": []byte(manifest)}}}
		if got := strings.Join(c.Again(nil, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("cargo %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
}

func TestTheIndexListsEveryVersion(t *testing.T) {
	doc, err := index(nil).List(strings.NewReader(`{"name":"a","vers":"1.0.0","cksum":"x","yanked":true,"pubtime":"2026-01-02T03:04:05Z"}` + "\n" + `{"name":"a","vers":"1.1.0","cksum":"y","yanked":false,"pubtime":"2026-02-02T03:04:05Z"}` + "\n"))
	if err != nil || !doc.Listed["1.0.0"] || !doc.Listed["1.1.0"] || !doc.Withdrawn["1.0.0"] || doc.Withdrawn["1.1.0"] || doc.Times["1.1.0"] == "" {
		t.Errorf("%+v, %v", doc, err)
	}
}
