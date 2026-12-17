//go:build linux

package runhistory

import (
	"os"
	"strings"
	"testing"

	"github.com/superbiche/safe/internal/projectlane"
)

func TestProjectList(t *testing.T) {
	home := t.TempDir()
	store := projectlane.OneShotStore{Home: home, Config: home + "/config"}
	dir := store.Config + "/run"
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	doc := `{"schema_version":1,"projects":[{"path":"/a/\"é\b\f\\\t\u007f<>&\u2028\\u2029","added":"date\t\n\u0000","dev":0,"inode":0}]}`
	if err := os.WriteFile(dir+"/one-shot-projects.json", []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ProjectList(store)
	path := `"/a/\\"é\\b\\f\\\\\\t\\u007f<>&` + "\u2028" + `\\\\u2029"`
	date := `date\t\n\u0000`
	want := "PROJECT" + strings.Repeat(" ", 54) + "ADDED" + strings.Repeat(" ", 22) + "STATE\n" +
		path + strings.Repeat(" ", 61-len(path)) + date + strings.Repeat(" ", 27-len(date)) + "directory gone\n"
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}
}
