package grypedb

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClean(t *testing.T) {
	home := t.TempDir()
	db := filepath.Join(home, ".cache", "grype", "db")
	now := time.Now()
	old := now.Add(-25 * time.Hour)
	age := func(p string) {
		t.Helper()
		if err := os.Chtimes(p, old, old); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
		age(p)
	}
	if err := Clean(home, now); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("created database")
	}
	for _, tc := range []struct {
		name, kind string
		remove     bool
	}{
		{"6", "", false}, {"grype-db-download", "", false}, {"grype-db-download123.save", "", false},
		{"grype-db-download1", "", true}, {"grype-db-download2", "empty", true},
		{"grype-db-download3", "recent", false}, {"grype-db-download4", "active", false},
		{"grype-db-download5", "import.json", false}, {"grype-db-download6", "unknown", false},
		{"grype-db-download7", "link", false}, {"grype-db-download8", "filelink", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(db, tc.name)
			path := filepath.Join(dir, "vulnerability.db")
			if tc.kind == "link" {
				if err := os.Symlink("6", dir); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
				switch tc.kind {
				case "empty":
				case "filelink":
					if err := os.Symlink("../6/vulnerability.db", path); err != nil {
						t.Fatal(err)
					}
				default:
					write(path)
				}
				switch tc.kind {
				case "unknown", "import.json":
					write(filepath.Join(dir, tc.kind))
				case "active":
					if err := os.Chtimes(path, now, now); err != nil {
						t.Fatal(err)
					}
				}
				if tc.kind != "recent" {
					age(dir)
				}
			}
			if err := Clean(home, now); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Lstat(dir); os.IsNotExist(err) != tc.remove {
				t.Fatalf("dir: %v", err)
			}
			if !tc.remove {
				if _, err := os.Stat(path); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestCacheLink(t *testing.T) {
	home := t.TempDir()
	stage := filepath.Join(home, "other", "grype", "db", "grype-db-download1")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(home, ".cache")); err != nil {
		t.Fatal(err)
	}
	if err := Clean(home, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stage); err != nil {
		t.Fatal(err)
	}
}
