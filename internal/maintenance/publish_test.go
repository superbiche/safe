package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/superbiche/safe/internal/sas"
)

func TestPublishIsAtomicAndNeverReplacesAFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "results")
	signed := []byte("signed test envelope")
	s := sas.Snapshot{Results: []sas.Result{{Gap: "release_not_listed"}}}
	publish := func(ctx context.Context) (publication, error) { return storeBundle(ctx, dir, signed, s) }
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := publish(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost: %v", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("cancelled publication left files", files, err)
	}
	var writers sync.WaitGroup
	for range 8 {
		writers.Go(func() {
			p, err := publish(t.Context())
			if err != nil || p.Availability != "none" || p.Observed != 0 || p.Requested != 1 || p.File != sas.Digest(signed)+".dsse.json" {
				t.Errorf("concurrent delivery: %+v %v", p, err)
			}
		})
	}
	writers.Wait()
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	path := filepath.Join(dir, files[0].Name())
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("wrong file mode", err)
	}
	if err := os.WriteFile(path, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(t.Context()); err == nil {
		t.Fatal("accepted a conflicting bundle")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "other" {
		t.Fatal("replaced existing bytes")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	same := filepath.Join(dir, "other")
	if err := os.WriteFile(same, signed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(same, path); err != nil {
		t.Fatal(err)
	}
	if _, err := publish(t.Context()); err == nil {
		t.Fatal("accepted a symlink")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := storeBundle(t.Context(), dir, []byte("another result"), s); err == nil {
		t.Fatal("accepted a non-private directory")
	}
}
