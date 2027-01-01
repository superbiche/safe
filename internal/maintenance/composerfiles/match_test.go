package composerfiles

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/sas/catalog"
)

type zipEntry struct {
	name    string
	body    []byte
	mode    fs.FileMode
	hasMode bool
	flags   uint16
}

func buildZip(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{
			Name:   e.name,
			Method: zip.Deflate,
			Flags:  e.flags,
		}
		if e.hasMode {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("create zip header %q: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := w.Write(e.body); err != nil {
				t.Fatalf("write zip entry %q: %v", e.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func makeRelease(name string, raw []byte) catalog.Release {
	s256 := sha256.Sum256(raw)
	s1 := sha1.Sum(raw)
	return catalog.Release{
		Ecosystem:   "composer",
		Name:        name,
		Version:     "1.2.3",
		Source:      "https://api.github.com/repos/example/secret-repo/zipball/" + strings.Repeat("a", 40),
		Integrity:   "shasum:" + hex.EncodeToString(s1[:]),
		SHA256:      hex.EncodeToString(s256[:]),
		PublishedAt: "2026-12-01T00:00:00Z",
	}
}

type fixture struct {
	project     string
	archivesDir string
	archives    *os.Root
	release     catalog.Release
	pkgDir      string
}

func newFixture(t *testing.T, pkgName string, files map[string][]byte, extraZip []zipEntry) fixture {
	t.Helper()
	base := t.TempDir()
	project := filepath.Join(base, "secret-project-marker")
	archivesDir := filepath.Join(base, "archives")
	if err := os.MkdirAll(project, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(archivesDir, 0755); err != nil {
		t.Fatal(err)
	}

	top := "example-pkg-0123456789abcdef0123456789abcdef01234567"
	entries := []zipEntry{{name: top + "/", mode: fs.ModeDir | 0755, hasMode: true}}
	pkgDir := filepath.Join(project, "vendor", filepath.FromSlash(pkgName))
	if err := os.MkdirAll(pkgDir, 0755); err != nil {
		t.Fatal(err)
	}
	for rel, body := range files {
		entries = append(entries, zipEntry{name: top + "/" + rel, body: body, mode: 0644, hasMode: true})
		full := filepath.Join(pkgDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	entries = append(entries, extraZip...)

	raw := buildZip(t, entries)
	rel := makeRelease(pkgName, raw)
	if err := os.WriteFile(filepath.Join(archivesDir, rel.SHA256+".zip"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(archivesDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return fixture{
		project:     project,
		archivesDir: archivesDir,
		archives:    root,
		release:     rel,
		pkgDir:      pkgDir,
	}
}

func assertSafeError(t *testing.T, err, want error, f fixture, extraForbidden ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %v, got nil", want)
	}
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n") {
		t.Fatalf("error contains newline: %q", msg)
	}
	forbidden := append([]string{
		f.project,
		f.archivesDir,
		"secret-project-marker",
		f.release.Name,
		f.release.Source,
		f.release.SHA256,
		f.release.Integrity,
	}, extraForbidden...)
	for _, needle := range forbidden {
		if needle != "" && strings.Contains(msg, needle) {
			t.Fatalf("error %q leaked forbidden detail %q", msg, needle)
		}
	}
}

func TestManifestRequiresMeasuredBoundedArchive(t *testing.T) {
	files := map[string][]byte{"composer.json": []byte(`{"name":"acme/lib","provide":{"acme/api":"1.0"}}`)}
	f := newFixture(t, "acme/lib", files, nil)
	got, err := Manifest(t.Context(), f.archives, f.release)
	if err != nil || !bytes.Equal(got, files["composer.json"]) {
		t.Fatal(err)
	}
	wrong := f.release
	wrong.SHA256 = strings.Repeat("a", 64)
	_, err = Manifest(t.Context(), f.archives, wrong)
	assertSafeError(t, err, ErrArchive, f)
	files["composer.json"] = bytes.Repeat([]byte("X"), (1<<20)+1)
	f = newFixture(t, "acme/lib", files, nil)
	_, err = Manifest(t.Context(), f.archives, f.release)
	assertSafeError(t, err, ErrArchive, f)
}

func TestMatchSuccess(t *testing.T) {
	large := bytes.Repeat([]byte("composer-stream-chunk-0123456789\n"), 3000) // ~99 KiB, > 3 chunks
	files := map[string][]byte{
		"composer.json":     []byte(`{"name":"acme/secret-pkg"}`),
		"src/Logger.php":    []byte("<?php\nclass Logger {}\n"),
		"src/sub/empty.txt": nil,
		"src/large.bin":     large,
	}
	extraZip := []zipEntry{
		{name: "example-pkg-0123456789abcdef0123456789abcdef01234567/empty-in-zip/", mode: fs.ModeDir | 0755, hasMode: true},
	}
	f := newFixture(t, "acme/secret-pkg", files, extraZip)

	// Extra empty directories in installed tree are ignored.
	if err := os.MkdirAll(filepath.Join(f.pkgDir, "empty-installed", "nested-empty"), 0755); err != nil {
		t.Fatal(err)
	}

	got, err := Match(t.Context(), f.project, f.archives, f.release)
	if err != nil {
		t.Fatalf("Match failed: %v", err)
	}
	if got != len(files) {
		t.Fatalf("got %d matched files, want %d", got, len(files))
	}
}

func TestMatchComposerVendorAlongsideGeneratedFiles(t *testing.T) {
	files := map[string][]byte{
		"composer.json":  []byte(`{"name":"composer/ca-bundle"}`),
		"src/Bundle.php": []byte("<?php\n"),
	}
	f := newFixture(t, "composer/ca-bundle", files, nil)

	// Sibling Composer-generated files in vendor/composer/ must not interfere.
	if err := os.WriteFile(filepath.Join(f.project, "vendor", "composer", "installed.json"), []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}

	got, err := Match(t.Context(), f.project, f.archives, f.release)
	if err != nil || got != 2 {
		t.Fatalf("got (%d, %v), want (2, nil)", got, err)
	}
}

func TestMatchZipWithoutExplicitTopDirEntry(t *testing.T) {
	base := t.TempDir()
	project := filepath.Join(base, "proj")
	archivesDir := filepath.Join(base, "archives")
	pkgDir := filepath.Join(project, "vendor", "acme", "pkg")
	if err := os.MkdirAll(pkgDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(archivesDir, 0755); err != nil {
		t.Fatal(err)
	}

	composerJSON := []byte(`{"name":"acme/pkg"}`)
	if err := os.WriteFile(filepath.Join(pkgDir, "composer.json"), composerJSON, 0644); err != nil {
		t.Fatal(err)
	}
	raw := buildZip(t, []zipEntry{
		{name: "acme-pkg-deadbeef/composer.json", body: composerJSON},
	})
	rel := makeRelease("acme/pkg", raw)
	if err := os.WriteFile(filepath.Join(archivesDir, rel.SHA256+".zip"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(archivesDir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	got, err := Match(t.Context(), project, root, rel)
	if err != nil || got != 1 {
		t.Fatalf("got (%d, %v), want (1, nil)", got, err)
	}
}

func TestMatchMismatches(t *testing.T) {
	large := bytes.Repeat([]byte("a"), 80*1024)
	baseFiles := func() map[string][]byte {
		return map[string][]byte{
			"composer.json":  []byte(`{"name":"acme/secret-pkg"}`),
			"src/secret.php": []byte("<?php echo 1;\n"),
			"src/large.bin":  append([]byte(nil), large...),
		}
	}

	cases := []struct {
		name   string
		mutate func(t *testing.T, f fixture)
	}{
		{
			name: "modified single byte in small file",
			mutate: func(t *testing.T, f fixture) {
				if err := os.WriteFile(filepath.Join(f.pkgDir, "src", "secret.php"), []byte("<?php echo 2;\n"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "modified byte in later chunk",
			mutate: func(t *testing.T, f fixture) {
				mod := append([]byte(nil), large...)
				mod[70*1024] = 'b'
				if err := os.WriteFile(filepath.Join(f.pkgDir, "src", "large.bin"), mod, 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "truncated installed file",
			mutate: func(t *testing.T, f fixture) {
				if err := os.WriteFile(filepath.Join(f.pkgDir, "src", "secret.php"), []byte("<?php"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "trailing byte on installed file",
			mutate: func(t *testing.T, f fixture) {
				if err := os.WriteFile(filepath.Join(f.pkgDir, "src", "secret.php"), []byte("<?php echo 1;\nX"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "extra file in root",
			mutate: func(t *testing.T, f fixture) {
				if err := os.WriteFile(filepath.Join(f.pkgDir, "extra-secret.php"), []byte("extra"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "extra file in nested directory",
			mutate: func(t *testing.T, f fixture) {
				p := filepath.Join(f.pkgDir, "newdir", "extra-secret.php")
				if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte("extra"), 0644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "missing file",
			mutate: func(t *testing.T, f fixture) {
				if err := os.Remove(filepath.Join(f.pkgDir, "src", "secret.php")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "directory replaces regular file",
			mutate: func(t *testing.T, f fixture) {
				p := filepath.Join(f.pkgDir, "src", "secret.php")
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(p, 0755); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
			tc.mutate(t, f)
			n, err := Match(t.Context(), f.project, f.archives, f.release)
			if n != 0 {
				t.Fatalf("got count %d, want 0", n)
			}
			assertSafeError(t, err, ErrMismatch, f, "secret.php", "extra-secret.php")
		})
	}
}

func TestMatchInvalidRequest(t *testing.T) {
	f := newFixture(t, "acme/secret-pkg", map[string][]byte{
		"composer.json": []byte(`{}`),
	}, nil)

	t.Run("nil context", func(t *testing.T) {
		var nilCtx context.Context
		n, err := Match(nilCtx, f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrInvalidRequest, f)
	})

	cases := []struct {
		name     string
		project  string
		archives *os.Root
		mutate   func(catalog.Release) catalog.Release
	}{
		{"empty project", "", f.archives, nil},
		{"project with nul", f.project + "\x00bad", f.archives, nil},
		{"nil archives", f.project, nil, nil},
		{"wrong ecosystem", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Ecosystem = "npm"; return r }},
		{"empty ecosystem", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Ecosystem = ""; return r }},
		{"name without vendor", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Name = "monolog"; return r }},
		{"name with traversal", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Name = "../evil"; return r }},
		{"name with extra slash", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Name = "a/b/c"; return r }},
		{"uppercase name", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Name = "Acme/Pkg"; return r }},
		{"name with backslash", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Name = `acme\pkg`; return r }},
		{"short sha256", f.project, f.archives, func(r catalog.Release) catalog.Release { r.SHA256 = "abcd"; return r }},
		{"uppercase sha256", f.project, f.archives, func(r catalog.Release) catalog.Release { r.SHA256 = strings.ToUpper(r.SHA256); return r }},
		{"traversal sha256", f.project, f.archives, func(r catalog.Release) catalog.Release { r.SHA256 = "../" + r.SHA256[3:]; return r }},
		{"missing shasum prefix", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Integrity = strings.Repeat("a", 40); return r }},
		{"wrong integrity prefix", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Integrity = "sha1:" + strings.Repeat("a", 40); return r }},
		{"uppercase sha1", f.project, f.archives, func(r catalog.Release) catalog.Release {
			r.Integrity = "shasum:" + strings.Repeat("A", 40)
			return r
		}},
		{"short sha1", f.project, f.archives, func(r catalog.Release) catalog.Release { r.Integrity = "shasum:abcd"; return r }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rel := f.release
			if tc.mutate != nil {
				rel = tc.mutate(rel)
			}
			n, err := Match(t.Context(), tc.project, tc.archives, rel)
			if n != 0 {
				t.Fatalf("got %d, want 0", n)
			}
			assertSafeError(t, err, ErrInvalidRequest, f)
		})
	}
}

func TestMatchArchiveVerificationFailures(t *testing.T) {
	baseFiles := map[string][]byte{"composer.json": []byte(`{"name":"acme/secret-pkg"}`)}

	t.Run("missing archive", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		if err := os.Remove(filepath.Join(f.archivesDir, f.release.SHA256+".zip")); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive sha256 mismatch", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		zipPath := filepath.Join(f.archivesDir, f.release.SHA256+".zip")
		if err := os.WriteFile(zipPath, []byte("not-the-zip"), 0600); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive sha1 mismatch", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		rel := f.release
		rel.Integrity = "shasum:" + strings.Repeat("0", 40)
		if rel.Integrity == f.release.Integrity {
			rel.Integrity = "shasum:" + strings.Repeat("1", 40)
		}
		n, err := Match(t.Context(), f.project, f.archives, rel)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("corrupt bytes matching both digests", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		corrupt := []byte("definitely-not-a-zip-archive")
		rel := makeRelease("acme/secret-pkg", corrupt)
		if err := os.WriteFile(filepath.Join(f.archivesDir, rel.SHA256+".zip"), corrupt, 0600); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, rel)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive symlink inside root", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		zipPath := filepath.Join(f.archivesDir, f.release.SHA256+".zip")
		other := filepath.Join(f.archivesDir, "other.zip")
		if err := os.Rename(zipPath, other); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other.zip", zipPath); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive symlink outside root", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		zipPath := filepath.Join(f.archivesDir, f.release.SHA256+".zip")
		outside := filepath.Join(t.TempDir(), "outside.zip")
		if err := os.Rename(zipPath, outside); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, zipPath); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive FIFO does not hang", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		zipPath := filepath.Join(f.archivesDir, f.release.SHA256+".zip")
		if err := os.Remove(zipPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(zipPath, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		n, err := Match(ctx, f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("archive is directory", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles, nil)
		zipPath := filepath.Join(f.archivesDir, f.release.SHA256+".zip")
		if err := os.Remove(zipPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(zipPath, 0700); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})
}

func TestMatchMalformedZipEntries(t *testing.T) {
	top := "example-pkg-0123456789abcdef0123456789abcdef01234567"
	composerBody := []byte(`{"name":"acme/secret-pkg"}`)

	cases := []struct {
		name    string
		entries []zipEntry
	}{
		{
			name:    "empty zip",
			entries: nil,
		},
		{
			name: "missing root composer.json",
			entries: []zipEntry{
				{name: top + "/src/A.php", body: []byte("<?php"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "no common top directory root file",
			entries: []zipEntry{
				{name: "composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "two top directories",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: "other-top/file.php", body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "second empty top directory",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: "__MACOSX/", mode: fs.ModeDir | 0755, hasMode: true},
			},
		},
		{
			name: "duplicate file path",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "duplicate directory path",
			entries: []zipEntry{
				{name: top + "/src/", mode: fs.ModeDir | 0755, hasMode: true},
				{name: top + "/src/", mode: fs.ModeDir | 0755, hasMode: true},
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "file and directory same path",
			entries: []zipEntry{
				{name: top + "/src/", mode: fs.ModeDir | 0755, hasMode: true},
				{name: top + "/src", body: []byte("x"), mode: 0644, hasMode: true},
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "file at ancestor of file",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/src", body: []byte("x"), mode: 0644, hasMode: true},
				{name: top + "/src/A.php", body: []byte("y"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "file at ancestor of directory",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/src", body: []byte("x"), mode: 0644, hasMode: true},
				{name: top + "/src/empty/", mode: fs.ModeDir | 0755, hasMode: true},
			},
		},
		{
			name: "absolute path",
			entries: []zipEntry{
				{name: "/" + top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "dot slash prefix",
			entries: []zipEntry{
				{name: "./" + top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "unclean inner dot segment",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/./a.php", body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "unclean double slash",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "//a.php", body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "unclean dir double trailing slash",
			entries: []zipEntry{
				{name: top + "//", mode: fs.ModeDir | 0755, hasMode: true},
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "traversal segment",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/../escape.php", body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "leading traversal",
			entries: []zipEntry{
				{name: "../" + top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
			},
		},
		{
			name: "backslash path",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + `\src\a.php`, body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "nul byte in path",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/a\x00b.php", body: []byte("x"), mode: 0644, hasMode: true},
			},
		},
		{
			name: "symlink entry",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/link", body: []byte("composer.json"), mode: fs.ModeSymlink | 0777, hasMode: true},
			},
		},
		{
			name: "symlink entry with trailing slash",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/linkdir/", mode: fs.ModeSymlink | 0777, hasMode: true},
			},
		},
		{
			name: "fifo entry",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/pipe", mode: fs.ModeNamedPipe | 0644, hasMode: true},
			},
		},
		{
			name: "socket entry",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/sock", mode: fs.ModeSocket | 0644, hasMode: true},
			},
		},
		{
			name: "device entry",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/dev", mode: fs.ModeDevice | 0644, hasMode: true},
			},
		},
		{
			name: "directory entry with payload",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true},
				{name: top + "/dir", body: []byte("unexpected"), mode: fs.ModeDir | 0755, hasMode: true},
			},
		},
		{
			name: "encrypted entry",
			entries: []zipEntry{
				{name: top + "/composer.json", body: composerBody, mode: 0644, hasMode: true, flags: 0x1},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, "acme/secret-pkg", map[string][]byte{"composer.json": composerBody}, nil)
			raw := buildZip(t, tc.entries)
			rel := makeRelease("acme/secret-pkg", raw)
			if err := os.WriteFile(filepath.Join(f.archivesDir, rel.SHA256+".zip"), raw, 0600); err != nil {
				t.Fatal(err)
			}
			f.release = rel

			n, err := Match(t.Context(), f.project, f.archives, rel)
			if n != 0 {
				t.Fatalf("got %d, want 0", n)
			}
			assertSafeError(t, err, ErrArchive, f, "escape.php", "__MACOSX")
		})
	}
}

func TestMatchInstalledTreeSymlinksAndNonRegular(t *testing.T) {
	baseFiles := func() map[string][]byte {
		return map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
			"src/A.php":     []byte("<?php\n"),
		}
	}

	t.Run("missing vendor", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		if err := os.RemoveAll(filepath.Join(f.project, "vendor")); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("missing package directory", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		if err := os.RemoveAll(f.pkgDir); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("vendor is internal symlink", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		realVendor := filepath.Join(f.project, "real-vendor")
		if err := os.Rename(filepath.Join(f.project, "vendor"), realVendor); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real-vendor", filepath.Join(f.project, "vendor")); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("vendor is external symlink", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		outside := filepath.Join(t.TempDir(), "outside-vendor")
		if err := os.Rename(filepath.Join(f.project, "vendor"), outside); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(f.project, "vendor")); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("vendor scope is symlink", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		scope := filepath.Join(f.project, "vendor", "acme")
		realScope := filepath.Join(f.project, "vendor", "real-acme")
		if err := os.Rename(scope, realScope); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real-acme", scope); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("package dir is symlink", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		realPkg := filepath.Join(f.project, "vendor", "acme", "real-pkg")
		if err := os.Rename(f.pkgDir, realPkg); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real-pkg", f.pkgDir); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("symlink file inside package", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		target := filepath.Join(f.pkgDir, "src", "A.php")
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../composer.json", target); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("symlink inside otherwise empty directory", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		dir := filepath.Join(f.pkgDir, "extra-empty")
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../composer.json", filepath.Join(dir, "hidden-link")); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("FIFO at expected file path does not hang", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		target := filepath.Join(f.pkgDir, "src", "A.php")
		if err := os.Remove(target); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(target, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		n, err := Match(ctx, f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("FIFO at vendor path does not hang", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		vendorPath := filepath.Join(f.project, "vendor")
		if err := os.RemoveAll(vendorPath); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(vendorPath, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		n, err := Match(ctx, f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("FIFO as project root does not hang", func(t *testing.T) {
		f := newFixture(t, "acme/secret-pkg", baseFiles(), nil)
		fifoProject := filepath.Join(t.TempDir(), "project-fifo")
		if err := syscall.Mkfifo(fifoProject, 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		n, err := Match(ctx, fifoProject, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f, "project-fifo")
	})
}

func TestMatchExactExpansionBoundaryAndStreamCap(t *testing.T) {
	composerBody := []byte(`{"name":"acme/secret-pkg"}`)
	payload := bytes.Repeat([]byte("z"), 512)
	total := int64(len(composerBody) + len(payload))

	old := maxExpandedBytes
	maxExpandedBytes = total
	t.Cleanup(func() { maxExpandedBytes = old })

	f := newFixture(t, "acme/secret-pkg", map[string][]byte{
		"composer.json": composerBody,
		"data.bin":      payload,
	}, nil)
	got, err := Match(t.Context(), f.project, f.archives, f.release)
	if err != nil || got != 2 {
		t.Fatalf("exact boundary got (%d, %v), want (2, nil)", got, err)
	}

	// Stream-level cap catches expansion even when zip header size was not trusted.
	cmp := treeComparator{
		ctx:               t.Context(),
		remainingExpanded: 4,
		zbuf:              make([]byte, 16),
		fbuf:              make([]byte, 16),
	}
	if err := cmp.compareStreams(bytes.NewReader([]byte("12345")), bytes.NewReader([]byte("12345"))); !errors.Is(err, ErrArchive) {
		t.Fatalf("stream expansion cap got %v, want ErrArchive", err)
	}
}

func TestMatchBounds(t *testing.T) {
	t.Run("zip byte size limit", func(t *testing.T) {
		old := maxArchiveBytes
		maxArchiveBytes = 128
		t.Cleanup(func() { maxArchiveBytes = old })

		f := newFixture(t, "acme/secret-pkg", map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
			"data.bin":      bytes.Repeat([]byte("0123456789abcdef"), 32),
		}, nil)
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("zip expansion limit", func(t *testing.T) {
		old := maxExpandedBytes
		maxExpandedBytes = 4096
		t.Cleanup(func() { maxExpandedBytes = old })

		// Highly compressible payload stays small as ZIP bytes, exceeds expansion limit.
		f := newFixture(t, "acme/secret-pkg", map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
			"bomb.bin":      bytes.Repeat([]byte{0}, 16384),
		}, nil)
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("zip entry count limit", func(t *testing.T) {
		old := maxArchiveEntries
		maxArchiveEntries = 3
		t.Cleanup(func() { maxArchiveEntries = old })

		f := newFixture(t, "acme/secret-pkg", map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
			"a.php":         []byte("a"),
			"b.php":         []byte("b"),
			"c.php":         []byte("c"),
		}, nil)
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrArchive, f)
	})

	t.Run("directory walk entry limit", func(t *testing.T) {
		old := maxWalkEntries
		maxWalkEntries = 4
		t.Cleanup(func() { maxWalkEntries = old })

		f := newFixture(t, "acme/secret-pkg", map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
		}, nil)
		for i := range 5 {
			if err := os.Mkdir(filepath.Join(f.pkgDir, "empty-"+string(rune('a'+i))), 0755); err != nil {
				t.Fatal(err)
			}
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})

	t.Run("directory depth limit", func(t *testing.T) {
		old := maxDirDepth
		maxDirDepth = 3
		t.Cleanup(func() { maxDirDepth = old })

		f := newFixture(t, "acme/secret-pkg", map[string][]byte{
			"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
		}, nil)
		deep := filepath.Join(f.pkgDir, "a", "b", "c", "d")
		if err := os.MkdirAll(deep, 0755); err != nil {
			t.Fatal(err)
		}
		n, err := Match(t.Context(), f.project, f.archives, f.release)
		if n != 0 {
			t.Fatalf("got %d, want 0", n)
		}
		assertSafeError(t, err, ErrTree, f)
	})
}

func TestMatchCancellation(t *testing.T) {
	f := newFixture(t, "acme/secret-pkg", map[string][]byte{
		"composer.json": []byte(`{"name":"acme/secret-pkg"}`),
	}, nil)

	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		n, err := Match(ctx, f.project, f.archives, f.release)
		if n != 0 || !errors.Is(err, context.Canceled) {
			t.Fatalf("got (%d, %v), want (0, context.Canceled)", n, err)
		}
	})

	t.Run("deadline exceeded", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
		defer cancel()
		n, err := Match(ctx, f.project, f.archives, f.release)
		if n != 0 || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got (%d, %v), want (0, context.DeadlineExceeded)", n, err)
		}
	})
}
