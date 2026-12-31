package catalog

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestStagingPublishesOnlyVerifiedBytes(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	req := Request{Ecosystem: "composer", Name: "monolog/monolog"}
	bad := composerFixture(t, func(s map[string]any) { s["dist"] = composerDist(monologZipball, commit, strings.Repeat("a", 40)) })
	if _, err := newCollector(bad).stageComposer(t.Context(), req, now, root); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("unmatched digest: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("failed collection left a file", files, err)
	}
	collect := func() (Release, error) {
		return newCollector(composerFixture(t, nil)).stageComposer(t.Context(), req, now, root)
	}
	r, err := collect()
	if err != nil || CheckArchive(root, r) != nil {
		t.Fatal("unable to measure", err)
	}
	if _, err := collect(); err != nil {
		t.Fatal("a converging watch must verify the same bytes", err)
	}
	name := r.SHA256 + ".zip"
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != name {
		t.Fatal("unexpected archive", err)
	}
	if err := root.WriteFile(name, []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := collect(); !errors.Is(err, ErrStage) {
		t.Fatal("overwrote a mismatching file", err)
	}
	if raw, err := root.ReadFile(name); err != nil || string(raw) != "altered" {
		t.Fatal("replaced existing bytes")
	}
	if err := root.Rename(name, "other"); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("other", zipBytes, 0600); err != nil {
		t.Fatal(err)
	}
	if err := root.Symlink("other", name); err != nil {
		t.Fatal(err)
	}
	if err := CheckArchive(root, r); !errors.Is(err, ErrStage) {
		t.Fatal("followed a link")
	}
	if _, err := collect(); !errors.Is(err, ErrStage) {
		t.Fatal("reused a link")
	}
}
