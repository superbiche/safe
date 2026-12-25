package uv

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/lane"
)

func TestTheCommandThatAsksForAnotherVersion(t *testing.T) {
	root := t.TempDir()
	const manifest = "[project]\nname = \"demo\"\ndependencies = [\"held==1.0 ; python_version > '3'\", \"below[fast]>=1,<2\", \"free>=1\"]\n"
	if err := os.WriteFile(root+"/pyproject.toml", []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		line string
		pick lane.Pick
		want string
	}{
		{"add Fresh[x]>=1 other --dev", lane.Pick{Name: "fresh", Version: "1.2", Direct: true}, "uv add other --dev Fresh[x]==1.2"},
		{"--project p add fresh", lane.Pick{Name: "deep", Version: "1.2"}, "uv --project p add fresh --upgrade-package deep==1.2"},
		{"sync --group docs", lane.Pick{Name: "deep", Version: "1.2"}, "uv sync --upgrade-package deep==1.2 --group docs"},
		{"run --no-dev prog --flag", lane.Pick{Name: "free", Version: "2.0", Direct: true, CrossesMajor: true}, "uv run --upgrade-package free==2.0 --no-dev prog --flag"},
		{"--directory d sync --frozen", lane.Pick{Name: "deep", Version: "1.2"}, "uv --directory d lock --upgrade-package deep==1.2"},
		{"sync --locked", lane.Pick{Name: "deep", Version: "1.2"}, "uv lock --upgrade-package deep==1.2"},
		// pyproject.toml holds it at another version.
		{"sync", lane.Pick{Name: "held", Version: "1.2", Direct: true}, "uv add held==1.2 ; python_version > '3'"},
		{"lock --upgrade", lane.Pick{Name: "below", Version: "2.0", Direct: true, CrossesMajor: true}, "uv add below[fast]==2.0"},
		{"sync", lane.Pick{Name: "below", Version: "1.2", Direct: true}, "uv sync --upgrade-package below==1.2"},
		{"add fresh --dev", lane.Pick{Name: "held", Version: "1.2", Direct: true}, ""},
		{"sync", lane.Pick{Name: "held", Version: "1.2", Direct: true, Dir: "member"}, "uv sync --upgrade-package held==1.2"},
	} {
		args := strings.Fields(tc.line)
		c := &command{args: args, line: readLine(args), projectDir: root, start: root}
		if got := strings.Join(c.Again(nil, []lane.Pick{tc.pick}), " "); got != tc.want {
			t.Errorf("uv %s: got %q, want %q", tc.line, got, tc.want)
		}
	}
	// A requirements file would ask for the refused version again.
	c := &command{args: []string{"add", "-r", "r.txt"}, line: readLine([]string{"add", "-r", "r.txt"}), projectDir: root, start: root}
	c.line.operands = append(c.line.operands, "fresh==1.0")
	if got := c.Again(nil, []lane.Pick{{Name: "fresh", Version: "1.2", Direct: true}}); got != nil {
		t.Errorf("got %q", got)
	}
}

func TestPyPIListsEveryVersion(t *testing.T) {
	doc, err := pypi.List(strings.NewReader(`{"info": {"name": "Acme.App"}, "releases": {"1.0": [{"upload_time_iso_8601": "2026-01-01T00:00:00Z"}, {"upload_time_iso_8601": "2026-02-01T00:00:00Z", "yanked": true}],
		"1.1": [{"upload_time_iso_8601": "2026-03-01T00:00:00Z", "yanked": true}], "1.2": [], "1.3": [{"upload_time_iso_8601": "soon"}]}}`))
	if err != nil || doc.Name != "acme-app" || len(doc.Listed) != 2 || doc.Times["1.0"] != "2026-02-01T00:00:00Z" || doc.Withdrawn["1.0"] || !doc.Withdrawn["1.1"] {
		t.Errorf("%+v, %v", doc, err)
	}
	if _, err := pypi.List(strings.NewReader(`{"info": {"name": "acme"}, "urls": []}`)); err == nil {
		t.Error("the record of one release is a list")
	}
	if got := pypi.ListPath("acme-app"); got != "/pypi/acme-app/json" {
		t.Error(got)
	}
}
