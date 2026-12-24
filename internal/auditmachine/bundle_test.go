package auditmachine

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundleRoundTrip(t *testing.T) {
	d := t.TempDir()
	var tools []BundleTool
	for _, name := range bundleNames {
		tools = append(tools, BundleTool{name, fixtureTool(t, d, name), "v1"})
	}
	bundle := filepath.Join(d, "sub dir", "suite.tar.gz")
	if err := CreateBundle(bundle, "then", "here", tools); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(bundle)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil || h.Name != "manifest.json" {
		t.Fatal(h, err)
	}
	var m Manifest
	if err = json.NewDecoder(tr).Decode(&m); err != nil || m.Format != "safe-audit-scanner-bundle-v1" || m.Host != "here" || m.Created != "then" || len(m.Tools) != 3 {
		t.Fatal(m, err)
	}
	for i, tool := range tools {
		h, err = tr.Next()
		if err != nil || h.Name != "bin/"+tool.Name || m.Tools[i] != tool {
			t.Fatal(h, err)
		}
	}
	if _, err = tr.Next(); err != io.EOF {
		t.Fatal(err)
	}
	remote := d + "/normalized.tar.gz"
	if err = InstallBundle(bundle, remote, true); err != nil {
		t.Fatal(err)
	}
	for i, src := range []string{bundle, remote} {
		bin := d + "/bin"
		if i == 0 {
			if err = os.Mkdir(bin, 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.Symlink(tools[1].Source, bin+"/osv-scanner"); err != nil {
				t.Fatal(err)
			}
		}
		if err = InstallBundle(src, bin, false); err != nil {
			t.Fatal(err)
		}
		for _, tool := range tools {
			path := bin + "/" + tool.Name
			data, e := os.ReadFile(path)
			if e != nil || string(data) != fixtureBytes(tool.Name) {
				t.Fatal(path, e)
			}
			if info, e := os.Lstat(path); e != nil || info.Mode() != 0755 {
				t.Fatal(info, e)
			}
		}
	}
	// A failed read during creation cannot replace the last usable bundle.
	before, err := os.Stat(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Truncate(tools[2].Source, 0); err != nil {
		t.Fatal(err)
	}
	if CreateBundle(bundle, "then", "here", tools) == nil {
		t.Fatal("empty member accepted")
	}
	if info, e := os.Stat(bundle); e != nil || !os.SameFile(info, before) {
		t.Fatal(info, e)
	}
}

func TestBundleTakesOnlyStandalonePrograms(t *testing.T) {
	write := func(content string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(content), 0700); err != nil {
				t.Fatal(err)
			}
		}
	}
	link := func(target string) func(t *testing.T, path string) {
		return func(t *testing.T, path string) {
			dir := filepath.Dir(path)
			real := fixtureTool(t, dir+"/real", target)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}
	}
	const missing = "is not a standalone executable, or a part of it is missing"
	for _, c := range []struct {
		name, want string // want: what the refusal says, empty when the bundle is written
		put        func(t *testing.T, path string)
	}{
		{"elf", "", write(fixtureBytes("another"))},
		{"mach-o", "", write(fixtureMachO())},
		{"universal mach-o", "", write(fixtureUniversal())},
		{"elf magic only", missing, write("\x7fELF")},
		{"elf cut after its header", missing, write(fixtureBytes("another")[:64])},
		{"elf cut in its segment", missing, write(fixtureBytes("another")[:125])},
		{"mach-o cut in its segment", missing, write(fixtureMachO()[:106])},
		{"universal mach-o cut in its program", missing, write(fixtureUniversal()[:130])},
		{"link to a versioned program", "", link("syft-1.2.3")},
		{"script", "is a script, not a standalone executable", write("#!/bin/sh\nexec mise x -- syft\n")},
		{"script with no interpreter line", missing, write("exec syft\n")},
		{"short file", missing, write("#")},
		{"link to mise", "is a mise shim, not the scanner", link("mise")},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			var tools []BundleTool
			for _, name := range bundleNames {
				tools = append(tools, BundleTool{name, fixtureTool(t, d, name), "v1"})
			}
			c.put(t, tools[1].Source)
			bundle := d + "/out/bundle"
			err := CreateBundle(bundle, "then", "here", tools)
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "syft: "+tools[1].Source) {
				t.Fatalf("refusal = %v, want %q and the path", err, c.want)
			}
			if _, e := os.Lstat(d + "/out"); !os.IsNotExist(e) {
				t.Fatal("a refused bundle left something behind", e)
			}
		})
	}
}

func TestInvalidBundlePreservesInstall(t *testing.T) {
	for _, fault := range []string{"missing", "empty", "duplicate", "extra", "link", "truncated", "directory"} {
		t.Run(fault, func(t *testing.T) {
			d := t.TempDir()
			sentinel := fixtureTool(t, d+"/bin", bundleNames[0])
			bundle := d + "/bundle"
			f, err := os.Create(bundle)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			add := func(h tar.Header) {
				if e := tw.WriteHeader(&h); e != nil {
					t.Fatal(e)
				}
				if h.Size > 0 {
					if _, e := io.WriteString(tw, "x"); e != nil {
						t.Fatal(e)
					}
				}
			}
			add(tar.Header{Name: "bin/", Typeflag: tar.TypeDir})
			for i, name := range bundleNames {
				h := tar.Header{Name: "bin/" + name, Size: 1}
				if i == 2 {
					switch fault {
					case "missing":
						continue
					case "empty":
						h.Size = 0
					case "link":
						h.Typeflag = tar.TypeSymlink
						h.Linkname = "syft"
						h.Size = 0
					case "duplicate":
						add(h)
					case "extra":
						add(tar.Header{Name: "extra", Size: 1})
					case "directory":
						if err = os.Mkdir(d+"/bin/"+name, 0700); err != nil {
							t.Fatal(err)
						}
					}
				}
				add(h)
			}
			for _, w := range []io.Closer{tw, gz, f} {
				if err = w.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "truncated" {
				info, e := os.Stat(bundle)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.Truncate(bundle, info.Size()-1); e != nil {
					t.Fatal(e)
				}
			}
			if InstallBundle(bundle, d+"/bin", false) == nil {
				t.Fatal("installed invalid bundle")
			}
			if b, e := os.ReadFile(sentinel); e != nil || string(b) != fixtureBytes(bundleNames[0]) {
				t.Fatal(string(b), e)
			}
			if fault != "directory" && InstallBundle(bundle, d+"/upload", true) == nil {
				t.Fatal("accepted invalid upload")
			}
		})
	}
}
