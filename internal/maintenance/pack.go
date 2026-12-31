package maintenance

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"runtime"
	"strconv"
	"time"

	"github.com/superbiche/safe/internal/kev"
	"github.com/superbiche/safe/internal/roots"
	"github.com/superbiche/safe/internal/sas"
)

// A worker archive carries executable code. The receipt belongs on the
// trusted sender. Consumers of signed observations never need this archive.
type packedWorker struct {
	SchemaVersion  int    `json:"schema_version"`
	File           string `json:"file"`
	ArchiveSHA256  string `json:"archive_sha256"`
	ProgramSHA256  string `json:"program_sha256"`
	WorkerPlatform string `json:"worker_platform"`
	TargetPlatform string `json:"target_platform"`
	Requested      int    `json:"requested"`
	KEV            string `json:"kev"`
	KEVFetchedAt   string `json:"kev_fetched_at,omitempty"`
}

const (
	maxProgram = 40 << 20
	maxKEV     = 8 << 20
	kevDir     = "audit/ioc/catalogs/"
)

var errWorkerBuild = errors.New("use a static Linux build of safe with access to its own executable, or run sas collect on a prepared host")

// Read the actual executable, even during an upgrade. Neither PATH nor
// a later replacement of the installed file can select the worker.
func runningProgram() (*os.File, int64, error) {
	if runtime.GOOS != "linux" {
		return nil, 0, errWorkerBuild
	}
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return nil, 0, errWorkerBuild
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > maxProgram || !staticELF(f) {
		f.Close()
		return nil, 0, errWorkerBuild
	}
	return f, st.Size(), nil
}

func staticELF(program io.ReaderAt) bool {
	binary, err := elf.NewFile(program)
	if err != nil {
		return false
	}
	defer binary.Close()
	for _, p := range binary.Progs {
		if p.Type == elf.PT_INTERP {
			return false
		}
	}
	return true
}

// Read the original stamp first. Store.Save replaces data before the
// stamp. Reading in the opposite order could renew the lifetime of an
// older catalog during a concurrent refresh. Omit an unstable pair.
func workerKEV(data string, now time.Time) ([]byte, time.Time) {
	root, err := os.OpenRoot(data)
	if err != nil {
		return nil, time.Time{}
	}
	defer root.Close()
	const stamp = kevDir + "cisa-kev-fetched"
	before, err := readAt(root, stamp, 16, false)
	if err != nil {
		return nil, time.Time{}
	}
	raw, err := readAt(root, kevDir+"cisa-kev.json", maxKEV, false)
	if err != nil {
		return nil, time.Time{}
	}
	after, err := readAt(root, stamp, 16, false)
	if err != nil || !bytes.Equal(before, after) {
		return nil, time.Time{}
	}
	out, at, ok := kev.PublicTransfer(raw, before, now)
	if !ok || len(out) > maxKEV {
		return nil, time.Time{}
	}
	return out, at
}

// The worker owns an empty /work. Generate its record from constants.
// In particular, do not export any path from the preparing installation.
func workerRecord() []byte {
	layout := roots.Roots{Home: "/work/home", Config: "/work/config", Data: "/work/data", Cache: "/work/cache", Bin: "/work/bin", Completions: "/work/completions", Zshrc: "/work/home/.zshrc"}
	return []byte(layout.Text())
}

// Do not walk a directory or take filenames from registry or caller input.
// There is no shell script, credential, policy store or signing material.
func workerArchive(ctx context.Context, w sas.Watch, program io.Reader, size int64, catalog []byte, at time.Time) (packedWorker, []byte, error) {
	var zero packedWorker
	public, err := json.Marshal(w)
	if err != nil || len(public) > sas.MaxDocument || size <= 0 || size > maxProgram {
		return zero, nil, errWorkerBuild
	}
	var buf bytes.Buffer
	buf.Grow(int(size) + len(public) + len(catalog) + 8192)
	tw := tar.NewWriter(&buf)
	write := func(name string, mode, n int64, reader io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr := tar.Header{Name: name, Mode: mode, Size: n, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
		if err := tw.WriteHeader(&hdr); err != nil {
			return err
		}
		_, err := io.CopyN(tw, reader, n)
		return err
	}
	hash := sha256.New()
	if err := write("bin/safe-audit", 0700, size, io.TeeReader(program, hash)); err != nil {
		return zero, nil, err
	}
	receipt := packedWorker{SchemaVersion: sas.Schema, ProgramSHA256: hex.EncodeToString(hash.Sum(nil)), WorkerPlatform: runtime.GOOS + "/" + runtime.GOARCH, TargetPlatform: w.Platform, Requested: len(w.Public), KEV: "omitted"}
	type member struct {
		name    string
		content []byte
	}
	files := []member{{"bin/safe-roots", workerRecord()}, {"watch.json", public}}
	if len(catalog) > 0 {
		receipt.KEV = "included"
		receipt.KEVFetchedAt = at.UTC().Format(time.RFC3339)
		files = append(files, member{"data/" + kevDir + "cisa-kev.json", catalog},
			member{"data/" + kevDir + "cisa-kev-fetched", []byte(strconv.FormatInt(at.Unix(), 10) + "\n")})
	}
	for _, item := range files {
		if err := write(item.name, 0600, int64(len(item.content)), bytes.NewReader(item.content)); err != nil {
			return zero, nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return zero, nil, err
	}
	receipt.ArchiveSHA256 = sas.Digest(buf.Bytes())
	receipt.File = receipt.ArchiveSHA256 + ".worker.tar"
	return receipt, buf.Bytes(), nil
}

func (r Runner) pack(ctx context.Context, w sas.Watch, dir string) (packedWorker, error) {
	var zero packedWorker
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	program, size, err := runningProgram()
	if err != nil {
		return zero, err
	}
	defer program.Close()
	catalog, at := workerKEV(r.Host.Roots.Data, r.Origin.Clock())
	receipt, raw, err := workerArchive(ctx, w, program, size, catalog, at)
	if err != nil {
		return zero, err
	}
	root, err := privateDirectory(dir, "the Sas worker transfer")
	if err != nil {
		return zero, err
	}
	defer root.Close()
	if err := publishFile(ctx, root, receipt.File, raw); err != nil {
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		return zero, errors.New("cannot store the worker archive, check the private directory and existing file")
	}
	return receipt, nil
}
