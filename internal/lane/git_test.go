//go:build linux

package lane

import (
	"strings"
	"testing"
)

// The mode is git's raw one: a tree can hold a mode that git prints in another way.
func TestTreeEntryReadsTheRawMode(t *testing.T) {
	id := strings.Repeat("\x11", 20)
	tree := "100664 package-lock.json\x00" + id + "40000 sub\x00" + strings.Repeat("\x22", 20) + "100644 package.json\x00" + strings.Repeat("\x33", 20)
	if mode, got, err := TreeEntry([]byte(tree), 20, "package-lock.json"); err != nil || mode != "100664" || got != strings.Repeat("11", 20) {
		t.Fatalf("TreeEntry() = %q, %q, %v", mode, got, err)
	}
	if mode, got, err := TreeEntry([]byte(tree), 20, "nope"); err != nil || mode != "" || got != "" {
		t.Fatalf("an absent entry: %q, %q, %v", mode, got, err)
	}
}

// Every entry is checked, the wanted one or not: a malformed tree is no answer, neither "found" nor "absent".
func TestTreeEntryRefusesAMalformedTree(t *testing.T) {
	id := strings.Repeat("\x11", 20)
	good := "100644 package-lock.json\x00" + id
	for name, tree := range map[string]string{
		"no name":            "100644 package-lock.json",
		"a short id":         "100644 package-lock.json\x00abc",
		"named twice":        good + good,
		"a mode not octal":   "10064x a\x00" + id + good,
		"a mode too short":   "644 a\x00" + id + good,
		"a mode too long":    "1006440 a\x00" + id + good,
		"an empty name":      "100644 \x00" + id + good,
		"a slash in a name":  "100644 a/b\x00" + id + good,
		"cut short later on": good + "100644 z\x00abc",
	} {
		if mode, got, err := TreeEntry([]byte(tree), 20, "package-lock.json"); err == nil {
			t.Errorf("%s: read as %q, %q", name, mode, got)
		}
	}
}
