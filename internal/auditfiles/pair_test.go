package auditfiles

import (
	"context"
	"os"
	"testing"
)

func TestPair(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/first", "untouched")
	cb := func(*os.Root) ([]byte, []byte, error) { return []byte("one"), []byte("two"), nil }
	for _, bad := range []string{"", "..", ".", "../other", "a/b", "first", "/tmp"} {
		if UpdatePair(t.Context(), dir, "first", bad, cb) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := os.Symlink("first", dir+"/second"); err != nil {
		t.Fatal(err)
	}
	if UpdatePair(t.Context(), dir, "first", "second", cb) == nil {
		t.Fatal("followed symlink")
	}
	if err := os.Remove(dir + "/second"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if UpdatePair(ctx, dir, "first", "second", cb) == nil {
		t.Fatal("ignored cancellation")
	}
	data, err := os.ReadFile(dir + "/first")
	if err != nil || string(data) != "untouched" {
		t.Fatal("partial replacement")
	}
	if err := UpdatePair(t.Context(), dir, "first", "second", cb); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatal("stage residue", files, err)
	}
	for name, want := range map[string]string{"first": "one", "second": "two"} {
		path := dir + "/" + name
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal(name, err)
		}
		data, err := os.ReadFile(path)
		if err != nil || string(data) != want {
			t.Fatal(name, err)
		}
	}
}
