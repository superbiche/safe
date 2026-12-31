package maintenance

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/sas"
)

func workerFiles(t *testing.T, raw []byte) map[string][]byte {
	t.Helper()
	got := make(map[string][]byte)
	tr := tar.NewReader(bytes.NewReader(raw))
	for {
		header, err := tr.Next()
		if err == io.EOF {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		mode := int64(0600)
		if header.Name == "bin/safe-audit" {
			mode = 0700
		}
		if _, seen := got[header.Name]; seen || header.Typeflag != tar.TypeReg || header.Mode != mode || header.Format != tar.FormatUSTAR ||
			header.Uname != "" || header.Gname != "" || header.Linkname != "" || len(header.PAXRecords) != 0 {
			t.Fatal("unexpected member", header)
		}
		got[header.Name], err = io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestWorkerTransferCarriesOnlyPublicInputs(t *testing.T) {
	e := setup(t)
	const canary = "unrelated-project-or-credential"
	const raw = `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1234","notes":"unrelated-project-or-credential"}],"url":"unrelated-project-or-credential"}`
	for _, path := range []string{"config/config.json", "data/audit/ioc/catalogs/cisa-kev-attempt", "cache/private", "data/key.pem"} {
		e.write(path, canary)
	}
	store := kev.Store{Dir: e.runner.Host.Roots.Data + "/" + kevDir}
	at := e.now.Add(-4 * time.Hour)
	if err := store.Save([]byte(raw), at); err != nil {
		t.Fatal(err)
	}
	b, when := workerKEV(e.runner.Host.Roots.Data, e.now)
	if !at.Equal(when) {
		t.Fatal(at, when)
	}
	w := sas.Watch{SchemaVersion: 1, Platform: "darwin/arm64", Ecosystem: "npm", Public: []sas.Target{{Name: "launcher", Priority: true}, {Name: "payload", NPMOptionalOf: "launcher", NPMInstallAs: "payload-arm64"}}}
	if err := w.Check(e.now, e.runner.Origin.Public); err != nil {
		t.Fatal(err)
	}
	const exe = "the-running-program"
	pack := func() (packedWorker, []byte) {
		r, body, err := workerArchive(t.Context(), w, strings.NewReader(exe), int64(len(exe)), b, when)
		if err != nil {
			t.Fatal(err)
		}
		return r, body
	}
	r, body := pack()
	if r2, raw := pack(); r2 != r || !bytes.Equal(body, raw) {
		t.Fatal("not deterministic")
	}
	if bytes.Contains(body, []byte(canary)) || bytes.Contains(body, []byte(e.dir)) {
		t.Fatal("non-public input escaped")
	}
	if r.TargetPlatform != w.Platform || r.WorkerPlatform != runtime.GOOS+"/"+runtime.GOARCH || r.Requested != 2 || r.ProgramSHA256 != sas.Digest([]byte(exe)) || r.ArchiveSHA256 != sas.Digest(body) || r.File != r.ArchiveSHA256+".worker.tar" ||
		r.KEV != "included" || r.KEVFetchedAt != at.Format(time.RFC3339) {
		t.Fatal(r)
	}
	files := workerFiles(t, body)
	if len(files) != 5 || string(files["bin/safe-audit"]) != exe {
		t.Fatal("archive members")
	}
	watch, err := sas.ParseWatch(files["watch.json"])
	if err != nil || !reflect.DeepEqual(watch, w) {
		t.Fatal(err, watch)
	}
	record := e.write("copy/safe-roots", files["bin/safe-roots"])
	layout, err := roots.Read(record)
	if err != nil || layout.Data != "/work/data" || layout.Bin != "/work/bin" || layout.Config != "/work/config" {
		t.Fatal(layout, err)
	}
	for _, name := range []string{"cisa-kev.json", "cisa-kev-fetched"} {
		file := "data/" + kevDir + name
		e.write("copy/"+file, files[file])
	}
	worker := kev.Store{Dir: filepath.Join(e.dir, "copy/data", kevDir)}
	c, reason := worker.Read(e.now)
	if c == nil || !c.Lists("CVE-2026-1234") {
		t.Fatal(reason)
	}
	if stale, _ := worker.Read(at.Add(7*24*time.Hour + time.Second)); stale != nil {
		t.Fatal("packing renewed the original catalog")
	}
}

func TestWorkerOmitsUnusableCatalogAndKeepsWatch(t *testing.T) {
	for _, tc := range []string{"absent", "stale", "future", "invalid", "oversized", "fifo", "symlink", "stamp"} {
		t.Run(tc, func(t *testing.T) {
			e := setup(t)
			data := e.runner.Host.Roots.Data
			dir := filepath.Join(data, kevDir)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, "cisa-kev.json")
			at := e.now
			switch tc {
			case "stale":
				at = at.Add(-8 * 24 * time.Hour)
			case "future":
				at = at.Add(time.Second)
			}
			e.write(filepath.Join(dir, "cisa-kev-fetched"), []byte(at.Format(time.RFC3339)))
			const valid = `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1234"}]}`
			if tc != "stamp" {
				if err := (kev.Store{Dir: dir}).Save([]byte(valid), at); err != nil {
					t.Fatal(err)
				}
			} else {
				e.write(name, valid)
			}
			switch tc {
			case "absent", "fifo", "symlink":
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
				if tc == "fifo" {
					if err := syscall.Mkfifo(name, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if tc == "symlink" {
					if err := os.Symlink(e.write("external", valid), name); err != nil {
						t.Fatal(err)
					}
				}
			case "invalid":
				e.write(name, `{"count":2}`)
			case "oversized":
				if err := os.Truncate(name, maxKEV+1); err != nil {
					t.Fatal(err)
				}
			}
			b, when := workerKEV(data, e.now)
			if b != nil || !when.IsZero() {
				t.Fatal("unusable evidence exported")
			}
			watch := sas.Watch{SchemaVersion: 1, Platform: "linux/amd64", Ecosystem: "composer", Public: []sas.Target{{Name: "public/fixture"}}}
			r, raw, err := workerArchive(t.Context(), watch, strings.NewReader("static"), 6, b, when)
			if err != nil || r.KEV != "omitted" || r.KEVFetchedAt != "" || len(workerFiles(t, raw)) != 3 {
				t.Fatal(r, err)
			}
		})
	}
}

func TestWorkerPackingFailures(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := sas.Watch{SchemaVersion: 1, Platform: "linux/amd64", Ecosystem: "npm", Public: []sas.Target{{Name: "public"}}}
	for _, tc := range []struct {
		ctx  context.Context
		n    int64
		want error
	}{
		{ctx, 4, context.Canceled}, {t.Context(), 12, io.EOF}, {t.Context(), maxProgram + 1, errWorkerBuild},
	} {
		r, raw, err := workerArchive(tc.ctx, w, strings.NewReader("test"), tc.n, nil, time.Time{})
		if !errors.Is(err, tc.want) || raw != nil || r != (packedWorker{}) {
			t.Fatal(r, len(raw), err)
		}
	}
	if staticELF(strings.NewReader("bad program")) {
		t.Fatal("accepted invalid worker")
	}
	out := e.dir + "/staging"
	if _, err := e.runner.pack(ctx, w, out); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	w.Public = append(w.Public, sas.Target{Name: "payload", NPMOptionalOf: "public", NPMInstallAs: "internal"})
	e.runner.Origin.Public = func(eco, name string) bool { return name != "internal" }
	_, err := e.runner.execute(t.Context(), "sas pack", []string{"--watch", e.write("public.json", w), "--out-dir", out})
	if err == nil || !strings.Contains(err.Error(), "public install key") {
		t.Fatal("private key reached packing", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("failed check created output")
	}
}
