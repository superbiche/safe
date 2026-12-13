package auditmachine

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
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
			if e != nil || string(data) != "fixture "+tool.Name {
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
			if b, e := os.ReadFile(sentinel); e != nil || string(b) != "fixture "+bundleNames[0] {
				t.Fatal(string(b), e)
			}
			if fault != "directory" && InstallBundle(bundle, d+"/upload", true) == nil {
				t.Fatal("accepted invalid upload")
			}
		})
	}
}
