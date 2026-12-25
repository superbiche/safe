package linkpath

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFollow(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"project/packages/a/bin", "staged/tree/pkg/deep"} {
		if err := os.MkdirAll(root+"/"+dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, text := range map[string]string{
		"staged/tree/ws": "../packages/a", "staged/tree/up": "ws/../../..", "staged/tree/pkg/deep/ws": "../../ws", "staged/tree/pkg/bin": "deep/ws/bin",
		"staged/tree/gone": "../packages/none/x", "staged/tree/round": "round", "staged/tree/abs": "/usr", "same": "project",
	} {
		if err := os.Symlink(text, root+"/"+link); err != nil {
			t.Fatal(err)
		}
	}
	r := New(map[string]string{root + "/same/tree": root + "/staged/tree"})
	for path, want := range map[string]string{
		"project/tree/pkg/bin":        root + "/project/packages/a/bin",
		"project/tree/pkg/deep/ws/..": root + "/project/packages",
		"project/tree/up":             root,
		"same/tree/pkg/./deep//":      root + "/project/tree/pkg/deep",
		"project/tree/abs/bin/..":     "/usr",
	} {
		if got, err := r.Follow(root + "/" + path); err != nil || got != want {
			t.Errorf("%s leads to %s (%v), not %s", path, got, err, want)
		}
	}
	for path, want := range map[string]string{
		"project/tree/gone":                      root + "/project/packages/none/x",
		"project/tree/ws/dist/../../../..":       root,
		"project/tree/ws/dist/../../../tree/abs": "/usr",
	} {
		if got, err := r.Follow(root + "/" + path); !errors.Is(err, fs.ErrNotExist) || got != want {
			t.Errorf("%s leads to %s (%v), not %s", path, got, err, want)
		}
	}
	if _, err := r.Follow(root + "/project/tree/round"); !errors.Is(err, syscall.ELOOP) {
		t.Error(err)
	}
}
