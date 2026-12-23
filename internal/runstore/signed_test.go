package runstore

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const signedDayTest = "2026-03-01T04:05:06+01:00"
const portableTest = `{"schema":"safe-host-allow-export/1","exported":"2026-03-01","packages":{"z":{"sha":"a"},"a":{}},"install_allowances":[],"closure_allowances":[]}`
const signedTest = `{"schema":"safe-host-allow-export/2","exported":"2026-03-01","packages":{"z":{"sha":"a"},"a":{}},"install_allowances":[],"closure_allowances":[],"host":"alpha","exported_at":"2026-03-01T04:05:06+01:00"}`

func TestSignedHostExport(t *testing.T) {
	got, err := SignedHostExport([]byte(portableTest), "alpha", signedDayTest)
	if err != nil || string(got) != signedTest {
		t.Fatalf("%s %v", got, err)
	}
	for _, change := range [][2]string{
		{"/1", "/2"}, {"03-01", "02-29"}, {"[]", "null"}, {`"a":{}`, `"\u007a":{}`},
		{`"a":{}`, `"a":{},"x":9007199254740993`},
	} {
		in := strings.Replace(portableTest, change[0], change[1], 1)
		got, err := SignedHostExport([]byte(in), "alpha", signedDayTest)
		if strings.Contains(in, "9007199254740993") {
			if err != nil || !bytes.Contains(got, []byte("9007199254740993")) {
				t.Fatal("lost number")
			}
		} else if err == nil || got != nil {
			t.Errorf("accepted %q", in)
		}
	}
	for _, in := range []string{"", portableTest + " {}", strings.Replace(portableTest, "sha", "\xff", 1), signedTest} {
		if _, err := SignedHostExport([]byte(in), "alpha", signedDayTest); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
	for _, args := range [][2]string{{"../a", signedDayTest}, {"a", "2026-02-29T00:00:00Z"}, {"a", ""}} {
		if _, err := SignedHostExport([]byte(portableTest), args[0], args[1]); err == nil {
			t.Error(args)
		}
	}
}

func TestPublishSigned(t *testing.T) {
	const private = `{"schema":"safe-private-registries-export/2","host":"alpha","exported_at":"2026-03-01T00:00:00Z","registries":{}}`
	for _, tc := range []struct{ kind, raw string }{{"host-allow", signedTest}, {"private-registries", private}} {
		t.Run(tc.kind, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(root+"/nested/leaf", 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("nested/leaf", root+"/link"); err != nil {
				t.Fatal(err)
			}
			dir := root + "/link/.."
			dest := filepath.Join(root, "nested", tc.kind+".alpha.json")
			doc, sig := []byte(tc.raw+"\n\n"), []byte(strings.Repeat("x", 160000)+"\r\n")
			if err := PublishSigned(t.Context(), dir, tc.kind, "alpha", doc, sig); err != nil {
				t.Fatal(err)
			}
			check := func(path string, want []byte) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("%s: %v", path, err)
				}
				if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0600 {
					t.Fatal("not private")
				}
			}
			check(dest, doc)
			check(dest+".asc", sig)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if PublishSigned(ctx, dir, tc.kind, "alpha", doc, []byte("other")) == nil {
				t.Fatal("ignored cancellation")
			}
			for _, bad := range []struct {
				kind, host string
				doc, sig   []byte
			}{
				{"bad", "alpha", doc, sig}, {tc.kind, "..", doc, sig}, {tc.kind, "beta", doc, sig},
				{tc.kind, "alpha", doc, nil}, {tc.kind, "alpha", []byte("{}"), sig},
				{tc.kind, "alpha", []byte(tc.raw + "{}"), sig}, {tc.kind, "alpha", []byte(strings.Replace(tc.raw, "/2", "/1", 1)), sig},
			} {
				if PublishSigned(t.Context(), dir, bad.kind, bad.host, bad.doc, bad.sig) == nil {
					t.Error("accepted invalid request")
				}
			}
			check(dest, doc)
			check(dest+".asc", sig)
			if err := os.Remove(dest); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(dest, 0700); err != nil {
				t.Fatal(err)
			}
			if PublishSigned(t.Context(), dir, tc.kind, "alpha", doc, []byte("other")) == nil {
				t.Fatal("accepted directory")
			}
			check(dest+".asc", sig)
		})
	}
}

func TestPublishSignedConcurrent(t *testing.T) {
	dir := t.TempDir()
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			id := fmt.Sprint(i)
			doc := strings.Replace(signedTest, `"sha":"a"`, `"sha":"`+id+`"`, 1)
			if err := PublishSigned(t.Context(), dir, "host-allow", "alpha", []byte(doc), []byte(id)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	dest := filepath.Join(dir, "host-allow.alpha.json")
	raw, err := os.ReadFile(dest)
	id, err2 := os.ReadFile(dest + ".asc")
	if err != nil || err2 != nil || !bytes.Contains(raw, []byte(`"sha":"`+string(id)+`"`)) {
		t.Fatal("mixed generations")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 2 {
		t.Fatal("unexpected staging files")
	}
}
