package staging

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Archive receives the standalone SSH helper's gzip-compressed tar stream.
// The helper lists files, never directories, devices or symbolic links.
// tar may represent two names of the same regular file as a hard link.
func Archive(dest string, in io.Reader) error {
	return ArchiveFiles(dest, in)
}

// ArchiveFiles requires exactly the named regular files for an artifact
// transfer. With no names, use the project tree contract, including links.
func ArchiveFiles(dest string, in io.Reader, files ...string) error {
	return archiveFiles(dest, in, false, files)
}

// Bundle accepts the optional directory header produced by GNU tar and
// the descriptive manifest. Only the required binaries are extracted.
func Bundle(dest string, in io.Reader, files []string) error {
	if len(files) == 0 {
		return fs.ErrInvalid
	}
	return archiveFiles(dest, in, true, files)
}

func archiveFiles(dest string, in io.Reader, bundle bool, files []string) error {
	missing := make(map[string]bool, len(files))
	for _, name := range files {
		missing[name] = true
	}
	return build(dest, func(out *os.Root) error {
		gz, err := gzip.NewReader(in)
		if err != nil {
			return err
		}
		defer gz.Close()
		stream := &counted{Reader: gz}
		tr := tar.NewReader(stream)
		var end int64
		var manifest, bin bool
		for {
			h, err := tr.Next()
			if err == io.EOF {
				// archive/tar also accepts EOF at a header boundary without a
				// terminator. Require both end blocks and check the gzip trailer.
				if stream.n-end != 1024 || len(missing) != 0 {
					return io.ErrUnexpectedEOF
				}
				_, err = io.Copy(padding{}, gz)
				return err
			}
			if err != nil {
				return err
			}
			name := strings.TrimPrefix(h.Name, "./")
			if bundle {
				end = (stream.n + 511) / 512 * 512
				switch {
				case !bin && (name == "bin/" || name == "bin") && h.Typeflag == tar.TypeDir && h.Size == 0:
					bin = true
					continue
				case !manifest && name == "manifest.json" && h.Typeflag == tar.TypeReg:
					manifest = true
					// Drain its contents so end tracks the full member.
					if _, err := io.Copy(io.Discard, tr); err != nil {
						return err
					}
					end = (stream.n + 511) / 512 * 512
					continue
				case h.Size <= 0:
					return fs.ErrInvalid
				}
			}
			if !valid(name) {
				return fs.ErrInvalid
			}
			if len(files) > 0 {
				if !missing[name] || h.Typeflag != tar.TypeReg {
					return fs.ErrInvalid
				}
				delete(missing, name)
			}
			switch h.Typeflag {
			case tar.TypeReg:
				if err := writeFile(out, name, tr, h.Size, h.FileInfo().Mode(), h.ModTime); err != nil {
					return fmt.Errorf("extract %s: %w", name, err)
				}
			case tar.TypeLink:
				link := strings.TrimPrefix(h.Linkname, "./")
				if !valid(link) || h.Size != 0 {
					return fs.ErrInvalid
				}
				info, err := out.Lstat(link)
				if err != nil {
					return err
				}
				if !info.Mode().IsRegular() {
					return fs.ErrInvalid
				}
				if err := out.MkdirAll(filepath.Dir(name), 0700); err != nil {
					return err
				}
				if err := out.Link(link, name); err != nil {
					return err
				}
			default:
				return fmt.Errorf("unexpected archive entry %s", name)
			}
			end = (stream.n + 511) / 512 * 512
		}
	})
}

type counted struct {
	io.Reader
	n int64
}

func (r *counted) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	r.n += int64(n)
	return n, err
}

type padding struct{}

func (padding) Write(p []byte) (int, error) {
	for _, b := range p {
		if b != 0 {
			return 0, errors.New("data after tar end marker")
		}
	}
	return len(p), nil
}
