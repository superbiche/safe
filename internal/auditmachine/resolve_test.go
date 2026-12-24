package auditmachine

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The bytes of a program: a bundle takes no script.
func fixtureBytes(name string) string { return "\x7fELF fixture " + name }

func fixtureTool(t *testing.T, dir, name string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(fixtureBytes(name)), 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestToolResolution(t *testing.T) {
	d := t.TempDir()
	system, caller, probe := d+"/system", d+"/caller\n", d+"/probe with spaces"
	r, err := NewResolver("../../share/tools.list", system, caller, []string{probe})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"node", "npm", "syft", "curl", "unknown"} {
		fixtureTool(t, system, name)
		fixtureTool(t, caller, name)
	}
	for name, want := range map[string]string{"node": caller + "/node", "npm": caller + "/npm", "curl": system + "/curl", "unknown": system + "/unknown", "syft": "", "../curl": ""} {
		if got := r.Resolve(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	p := fixtureTool(t, probe, "syft")
	if got := r.Resolve("syft"); got != p {
		t.Fatal(got)
	}
	if got := r.Detect().Path("syft"); got != system+"/syft" {
		t.Fatal(got)
	}
	cached := fixtureTool(t, d, "cached")
	r.Cached = Entry{"syft": &cached}
	if got := r.Resolve("syft"); got != cached {
		t.Fatal(got)
	}
	t.Chdir(d)
	for _, bad := range []string{"cached", d, d + "/absent"} {
		r.Cached["syft"] = &bad
		if got := r.Resolve("syft"); got != p {
			t.Fatal(got)
		}
	}
	fixtureTool(t, d, "npm")
	r.Caller = "/missing:\n"
	if got := r.Resolve("npm"); got != "" {
		t.Fatal(got)
	}
	r.Caller = "/missing:"
	if got := r.Resolve("npm"); got != "./npm" {
		t.Fatal(got)
	}
}

func TestAvailability(t *testing.T) {
	d := t.TempDir()
	fixtureTool(t, d, "syft")
	r := Resolver{System: "/absent", Caller: d, Tools: []Tool{
		{Name: "syft", Class: "probed"},
		{Name: "npm", Class: "delegate"},
		{Name: "node", Class: "project"},
		{Name: "cargo", Class: "delegate"},
		{Name: "git", Class: "plain", Package: "git-core", Debian: "git"},
	}}
	answers := []Delegate{{"npm", "3", ""}, {"node", "4", ""}, {"cargo", "0", "/tools/cargo"}}
	doc, err := r.Report(answers)
	if err != nil || len(doc.Tools) != 5 || doc.Tools[0].Present || !doc.Tools[3].Present || *doc.Tools[3].Path != "/tools/cargo" ||
		!reflect.DeepEqual(doc.Unrecorded, []string{"syft"}) || !reflect.DeepEqual(doc.Relative, []string{"npm"}) || !reflect.DeepEqual(doc.Unclassified, []string{"node"}) {
		t.Fatal(doc, err)
	}
	var out strings.Builder
	if err := doc.Render(&out, "relative", "hint", "unknown"); err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{"MISSING (package: git-core, Debian: git)", "NOT LOOKED UP (relative)", "NOT CLASSIFIED (unknown)", "looked up on the caller's PATH: npm node cargo", "probe directories): syft"} {
		if !strings.Contains(out.String(), part) {
			t.Error(part, out.String())
		}
	}
	for _, bad := range [][]Delegate{answers[:2], answers[1:], append(answers, answers[0]), {{"npm", "127", ""}, answers[1], answers[2]}} {
		if _, err := r.Report(bad); err == nil {
			t.Error(bad)
		}
	}
	if got := Requirements([]string{"npm-audit", "cargo-audit", "npm", "composer-audit", "cargo-audit", ""}); !reflect.DeepEqual(got, []string{"npm", "cargo-audit", "composer"}) {
		t.Fatal(got)
	}
}
