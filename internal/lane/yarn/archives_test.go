//go:build linux

package yarn

import (
	"crypto/sha512"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestAnArchiveGivesItsPlaceToTheJudgedOne(t *testing.T) {
	sum := sha512.Sum512([]byte("judged"))
	lock, err := readLockfile(lockOf(strings.ReplaceAll(planLock, digest, hex.EncodeToString(sum[:]))))
	if err != nil {
		t.Fatal(err)
	}
	judged := map[string]string{
		"left-npm-1.0.0-0123456789-10c0.zip":              "judged",
		"left-patch-abcdef0123-0123456789-10c0.zip":       "judged",
		"left-patch-0000000000-0123456789-10c0.zip":       "another patch of the same package",
		"left-npm-1.0.0-0123456789-8.zip":                 "of another kind of cache",
		"left-npm-1.0.0-beta-0123456789-10c0.zip":         "another version",
		"left-npm-1.0.1-0123456789-10c0.zip":              "another version",
		"leftover-npm-1.0.0-0123456789-10c0.zip":          "another package",
		"native-npm-1.0.0-0123456789-10c0.zip":            "the lockfile has no checksum of it",
		".left-npm-1.0.0-0123456789-10c0.zip.partial.tmp": "being written",
	}
	put := func(files map[string]string) (dir string) {
		dir = t.TempDir()
		for name, content := range files {
			if err := os.WriteFile(dir+"/"+name, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	left := func(dir string) (names []string) {
		entries, _ := os.ReadDir(dir)
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names
	}
	dir := put(judged)
	if lock.dropOthers(dir) || len(left(dir)) != len(judged) {
		t.Fatalf("a cache with the judged archives changed: %v", left(dir))
	}
	judged["left-npm-1.0.0-0123456789-10c0.zip"] = "other"
	dir = put(judged)
	if !lock.dropOthers(dir) || len(left(dir)) != len(judged)-1 || slices.Contains(left(dir), "left-npm-1.0.0-0123456789-10c0.zip") {
		t.Fatalf("the archive of another artifact is still there: %v", left(dir))
	}
	if lock.dropOthers(dir) {
		t.Fatal("nothing was left to remove")
	}
}
