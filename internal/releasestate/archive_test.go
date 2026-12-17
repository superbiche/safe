package releasestate

import (
	"strings"
	"testing"
)

func TestArchive(t *testing.T) {
	const version = "1.2.3"
	for _, tc := range []struct {
		raw   string
		names []string
		want  string
	}{
		{" \t1.\n2.\v3\f\r", []string{"VERSION", "end", "rc=0", "a/.gitattributes.txt", ".gitattributes/x"}, "ok"},
		{version, []string{"VERSION", "name\n.gitattributes", "a\\.gitattributes"}, "ok"},
		{version, []string{"VERSION", ".gitattributes"}, "attributes"},
		{version, []string{"\xff\n/.gitattributes", "VERSION"}, "attributes"},
		{version, []string{"a/VERSION"}, "invalid"},
		{version, []string{"VERSION", ""}, "invalid"},
		{"1.2.4", []string{"VERSION", ".gitattributes"}, "version"},
		{"1.2.\u00a03", []string{"VERSION"}, "version"},
		{"1.2.\x003", []string{"VERSION"}, "version"},
		{"", []string{"VERSION"}, "version"},
	} {
		if got := Archive(version, tc.raw, tc.names); got != tc.want {
			t.Errorf("Archive(%q, %q) = %q, want %q", tc.raw, tc.names, got, tc.want)
		}
	}
	names := strings.Split(strings.Repeat("path\nwith tab\t/", 20000)+"VERSION", "/")
	if Archive(version, strings.Repeat(" ", 160000)+version, names) != "ok" {
		t.Fatal("large tree or VERSION rejected")
	}
	names[0] = ".gitattributes"
	if Archive(version, version, names) != "attributes" {
		t.Fatal("early attributes missed")
	}
}
