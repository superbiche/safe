package auditmachine

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/superbiche/safe/internal/staging"
)

// Manifest order is the order used by the original v1 writer.
var bundleNames = [...]string{"osv-scanner", "syft", "grype"}

type BundleTool struct {
	Name    string `json:"name"`
	Source  string `json:"source"`
	Version string `json:"version"`
}

type Manifest struct {
	Created string       `json:"created"`
	Host    string       `json:"host"`
	Format  string       `json:"format"`
	Tools   []BundleTool `json:"tools"`
}

func CreateBundle(dest, created, host string, tools []BundleTool) error {
	if len(tools) != len(bundleNames) {
		return os.ErrInvalid
	}
	for i, t := range tools {
		if t.Name != bundleNames[i] || !filepath.IsAbs(t.Source) || !executable(t.Source) {
			return os.ErrInvalid
		}
		if err := standalone(t.Source); err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	meta, err := json.MarshalIndent(Manifest{created, host, "safe-audit-scanner-bundle-v1", tools}, "", "  ")
	if err != nil {
		return err
	}
	return writeBundle(dest, append(meta, '\n'), tools)
}

// A bundle runs on another machine, so each member must be the scanner itself.
// A script (a version manager's shim, a wrapper) starts a program that stays
// here, and a link to mise is mise under the scanner's name. The version probe
// cannot tell them apart: on this machine all of them answer for the scanner.
func standalone(path string) error {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if filepath.Base(real) == "mise" {
		return fmt.Errorf("%s is a mise shim, not the scanner", path)
	}
	f, _, err := openRegular(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil && err != io.ErrUnexpectedEOF {
		return err
	}
	switch string(magic[:]) {
	case "\x7fELF", // Linux
		"\xcf\xfa\xed\xfe", "\xca\xfe\xba\xbe": // macOS: 64-bit, universal
		return nil
	}
	if string(magic[:2]) == "#!" {
		return fmt.Errorf("%s is a script, not a standalone executable", path)
	}
	return fmt.Errorf("%s is not a standalone executable", path)
}

// Publish only after the tar terminator and gzip trailer reached disk.
func writeBundle(dest string, manifest []byte, tools []BundleTool) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".bundle-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	err = pack(tw, manifest, tools)
	if e := tw.Close(); err == nil {
		err = e
	}
	if e := gz.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), dest)
}

func pack(tw *tar.Writer, manifest []byte, tools []BundleTool) error {
	if len(manifest) != 0 {
		if err := tw.WriteHeader(&tar.Header{Name: "manifest.json", Size: int64(len(manifest)), Mode: 0600}); err != nil {
			return err
		}
		if _, err := tw.Write(manifest); err != nil {
			return err
		}
	}
	for _, t := range tools {
		if err := packTool(tw, t); err != nil {
			return fmt.Errorf("%s: %w", t.Name, err)
		}
	}
	return nil
}

func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		f.Close()
		return nil, nil, os.ErrInvalid
	}
	return f, info, nil
}
func packTool(tw *tar.Writer, t BundleTool) error {
	f, before, err := openRegular(t.Source)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = tw.WriteHeader(&tar.Header{Name: "bin/" + t.Name, Mode: 0755, Size: before.Size(), ModTime: before.ModTime()}); err != nil {
		return err
	}
	if _, err = io.CopyN(tw, f, before.Size()); err != nil {
		return err
	}
	after, err := os.Stat(t.Source)
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return os.ErrInvalid
	}
	return nil
}

// InstallBundle checks the entire archive in private scratch. For SSH it
// emits a fresh tar of only the validated binaries, never reopening the
// operator's input for scp. Local replacements use same-filesystem renames.
func InstallBundle(src, dest string, remote bool) error {
	f, _, err := openRegular(src)
	if err != nil {
		return err
	}
	defer f.Close()
	parent := dest
	if remote {
		parent = filepath.Dir(dest)
	}
	if !filepath.IsAbs(parent) {
		return os.ErrInvalid
	}
	if err = os.MkdirAll(parent, 0755); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(parent, ".bundle-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var names []string
	var tools []BundleTool
	tree := filepath.Join(dir, "tree")
	for _, name := range bundleNames {
		names = append(names, "bin/"+name)
		tools = append(tools, BundleTool{Name: name, Source: filepath.Join(tree, "bin", name)})
	}
	if err = staging.Bundle(tree, f, names); err != nil {
		return err
	}
	if remote {
		return writeBundle(dest, nil, tools)
	}
	for _, t := range tools {
		if err = os.Chmod(t.Source, 0755); err != nil {
			return err
		}
		info, e := os.Lstat(filepath.Join(dest, t.Name))
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if e == nil && !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return os.ErrInvalid
		}
	}
	for _, t := range tools {
		if err = os.Rename(t.Source, filepath.Join(dest, t.Name)); err != nil {
			return err
		}
	}
	return nil
}
