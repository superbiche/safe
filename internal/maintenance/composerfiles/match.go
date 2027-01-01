// Package composerfiles performs a read-only, byte-exact comparison between
// one installed Composer package tree under project/vendor/<name> and its
// verified staged public GitHub ZIP archive under archives/<sha256>.zip.
//
// Callers validate composer.lock, installed metadata, exact source, and the
// signed catalog release before calling Match. Match performs no writes,
// extraction, execution, network access, or grant recording; it produces a
// local observation of a tree at rest.
package composerfiles

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/sas/catalog"
)

// Fixed diagnostics returned by Match. None of them carry paths, package
// names, URLs, digests, or OS error details.
var (
	ErrInvalidRequest = errors.New("invalid Composer release comparison request")
	ErrArchive        = errors.New("staged Composer archive could not be verified")
	ErrTree           = errors.New("installed Composer package tree could not be verified")
	ErrMismatch       = errors.New("installed Composer package files do not match staged archive")
)

// Bounds for one comparison. They are variables so tests can exercise them
// without allocating full-size fixtures.
var (
	maxArchiveBytes   int64 = 32 << 20  // 32 MiB staged ZIP ceiling
	maxExpandedBytes  int64 = 128 << 20 // 128 MiB total decompressed bytes ceiling
	maxArchiveEntries       = 10000     // maximum ZIP directory entries
	maxWalkEntries          = 20000     // maximum installed filesystem entries visited
	maxDirDepth             = 64        // maximum nested directory depth below package root
)

const (
	ecosystemComposer = "composer"
	rootManifestName  = "composer.json"
	streamChunkSize   = 32 * 1024
)

// Match compares every regular file under project/vendor/<release.Name> against
// archives/<release.SHA256>.zip. On complete path and byte equality (ignoring
// empty directories and requiring a root composer.json), it returns the number
// of matched regular files and a nil error.
//
// On any mismatch, invalid input, unsupported filesystem or archive entry,
// bound violation, or read failure, Match returns 0 and a fixed safe error. On
// context cancellation or deadline expiry, Match returns 0 and ctx.Err().
func Match(ctx context.Context, project string, archives *os.Root, release catalog.Release) (int, error) {
	if ctx == nil {
		return 0, ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if project == "" || strings.ContainsRune(project, 0) || archives == nil {
		return 0, ErrInvalidRequest
	}

	vendorName, pkgName, sha256Hex, sha1Hex, err := validateRelease(release)
	if err != nil {
		return 0, err
	}

	raw, err := readVerifiedArchive(ctx, archives, sha256Hex, sha1Hex)
	if err != nil {
		return 0, err
	}

	zipFiles, err := indexArchive(ctx, raw)
	if err != nil {
		return 0, err
	}

	pkgRoot, err := openPackageRoot(ctx, project, vendorName, pkgName)
	if err != nil {
		return 0, err
	}
	defer pkgRoot.Close()

	cmp := treeComparator{
		ctx:               ctx,
		zipFiles:          zipFiles,
		matched:           make(map[string]struct{}, len(zipFiles)),
		remainingExpanded: maxExpandedBytes,
		zbuf:              make([]byte, streamChunkSize),
		fbuf:              make([]byte, streamChunkSize),
	}
	if err := cmp.walk(pkgRoot, "", 0); err != nil {
		return 0, err
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(cmp.matched) != len(zipFiles) {
		return 0, ErrMismatch
	}
	return len(cmp.matched), nil
}

// Manifest reads only the root package metadata. Use the same archive,
// path, checksum and expansion limits as the installed-file comparison.
// No entry is extracted or run.
func Manifest(ctx context.Context, archives *os.Root, release catalog.Release) ([]byte, error) {
	if ctx == nil || archives == nil {
		return nil, ErrInvalidRequest
	}
	_, _, sha256Hex, sha1Hex, err := validateRelease(release)
	if err != nil {
		return nil, err
	}
	raw, err := readVerifiedArchive(ctx, archives, sha256Hex, sha1Hex)
	if err != nil {
		return nil, err
	}
	files, err := indexArchive(ctx, raw)
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	entry := files[rootManifestName]
	if entry.UncompressedSize64 > limit {
		return nil, ErrArchive
	}
	f, err := entry.Open()
	if err != nil {
		return nil, ErrArchive
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if closeErr := f.Close(); err != nil || closeErr != nil || len(data) > limit {
		return nil, ErrArchive
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return data, nil
}

func validateRelease(release catalog.Release) (vendorName, pkgName, sha256Hex, sha1Hex string, err error) {
	if release.Ecosystem != ecosystemComposer {
		return "", "", "", "", ErrInvalidRequest
	}
	eco, ok := projectlane.EcosystemOf(ecosystemComposer)
	if !ok || !eco.ValidName(release.Name) {
		return "", "", "", "", ErrInvalidRequest
	}
	vendorName, pkgName, ok = strings.Cut(release.Name, "/")
	if !ok || !validPathSegment(vendorName) || !validPathSegment(pkgName) {
		return "", "", "", "", ErrInvalidRequest
	}
	if !isLowerHex(release.SHA256, sha256.Size*2) {
		return "", "", "", "", ErrInvalidRequest
	}
	sha1Hex, ok = strings.CutPrefix(release.Integrity, "shasum:")
	if !ok || !isLowerHex(sha1Hex, sha1.Size*2) {
		return "", "", "", "", ErrInvalidRequest
	}
	return vendorName, pkgName, release.SHA256, sha1Hex, nil
}

func isLowerHex(s string, length int) bool {
	if len(s) != length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validPathSegment(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

// readVerifiedArchive loads archives/<sha256>.zip into memory without following
// symlinks or blocking on FIFOs, then checks both SHA-256 and SHA-1 against the
// signed release before any ZIP parsing occurs.
func readVerifiedArchive(ctx context.Context, archives *os.Root, sha256Hex, sha1Hex string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := sha256Hex + ".zip"
	pre, err := archives.Lstat(name)
	if err != nil || !pre.Mode().IsRegular() || pre.Size() < 1 || pre.Size() > maxArchiveBytes {
		return nil, ErrArchive
	}
	f, err := archives.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrArchive
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pre, info) || info.Size() < 1 || info.Size() > maxArchiveBytes {
		return nil, ErrArchive
	}

	var buf bytes.Buffer
	grow := info.Size()
	if grow > 1<<20 {
		grow = 1 << 20
	}
	buf.Grow(int(grow))

	chunk := make([]byte, streamChunkSize)
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		remaining := maxArchiveBytes + 1 - int64(buf.Len())
		if remaining <= 0 {
			return nil, ErrArchive
		}
		readSize := len(chunk)
		if int64(readSize) > remaining {
			readSize = int(remaining)
		}
		n, rerr := f.Read(chunk[:readSize])
		if n > 0 {
			if int64(buf.Len())+int64(n) > maxArchiveBytes {
				return nil, ErrArchive
			}
			buf.Write(chunk[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, ErrArchive
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw := buf.Bytes()
	if len(raw) == 0 {
		return nil, ErrArchive
	}

	sum256 := sha256.Sum256(raw)
	sum1 := sha1.Sum(raw)
	if hex.EncodeToString(sum256[:]) != sha256Hex || hex.EncodeToString(sum1[:]) != sha1Hex {
		return nil, ErrArchive
	}
	return raw, nil
}

// indexArchive parses the verified ZIP bytes and validates all entry paths,
// types, uniqueness, expansion bounds, common GitHub top directory, and
// presence of a root composer.json.
func indexArchive(ctx context.Context, raw []byte) (map[string]*zip.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, ErrArchive
	}
	if len(zr.File) == 0 || len(zr.File) > maxArchiveEntries {
		return nil, ErrArchive
	}

	seen := make(map[string]struct{}, len(zr.File))
	files := make(map[string]*zip.File, len(zr.File))
	top := ""
	var totalDeclared uint64

	for _, entry := range zr.File {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry.Flags&0x1 != 0 {
			return nil, ErrArchive
		}
		modeType := entry.Mode().Type()
		isDir := modeType == fs.ModeDir
		if !isDir && modeType != 0 {
			return nil, ErrArchive
		}

		rawName := entry.Name
		if rawName == "" || strings.ContainsAny(rawName, "\\\x00") || strings.HasPrefix(rawName, "/") {
			return nil, ErrArchive
		}
		trimmed := rawName
		if isDir {
			trimmed = strings.TrimSuffix(rawName, "/")
		}
		if trimmed == "" || trimmed == "." || !fs.ValidPath(trimmed) || path.Clean(trimmed) != trimmed || !filepath.IsLocal(trimmed) {
			return nil, ErrArchive
		}
		if _, dup := seen[trimmed]; dup {
			return nil, ErrArchive
		}
		seen[trimmed] = struct{}{}

		first, rel, hasSlash := strings.Cut(trimmed, "/")
		if !validPathSegment(first) {
			return nil, ErrArchive
		}
		if top == "" {
			top = first
		} else if first != top {
			return nil, ErrArchive
		}

		if isDir {
			if entry.UncompressedSize64 != 0 {
				return nil, ErrArchive
			}
			rc, err := entry.Open()
			if err != nil {
				return nil, ErrArchive
			}
			data, rerr := io.ReadAll(io.LimitReader(rc, 1))
			cerr := rc.Close()
			if rerr != nil || cerr != nil || len(data) != 0 {
				return nil, ErrArchive
			}
			continue
		}

		if !hasSlash || rel == "" {
			return nil, ErrArchive
		}
		if maxExpandedBytes < 0 || entry.UncompressedSize64 > uint64(maxExpandedBytes) || totalDeclared > uint64(maxExpandedBytes)-entry.UncompressedSize64 {
			return nil, ErrArchive
		}
		totalDeclared += entry.UncompressedSize64
		files[rel] = entry
	}

	if _, ok := files[rootManifestName]; !ok {
		return nil, ErrArchive
	}

	// Reject archives where a regular file occupies an ancestor path of another
	// entry (file or directory), e.g. "src" alongside "src/File.php" or "src/sub/".
	for full := range seen {
		_, rel, ok := strings.Cut(full, "/")
		if !ok {
			continue
		}
		for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
			if _, conflict := files[dir]; conflict {
				return nil, ErrArchive
			}
		}
	}

	return files, nil
}

// openPackageRoot opens project/vendor/<vendorName>/<pkgName> without following
// any symlink in the vendor chain.
func openPackageRoot(ctx context.Context, project, vendorName, pkgName string) (*os.Root, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Stat(project)
	if err != nil || !info.IsDir() {
		return nil, ErrTree
	}
	projectRoot, err := os.OpenRoot(project)
	if err != nil {
		return nil, ErrTree
	}
	defer projectRoot.Close()

	vendorRoot, err := openChildDir(projectRoot, "vendor")
	if err != nil {
		return nil, err
	}
	defer vendorRoot.Close()

	scopeRoot, err := openChildDir(vendorRoot, vendorName)
	if err != nil {
		return nil, err
	}
	defer scopeRoot.Close()

	return openChildDir(scopeRoot, pkgName)
}

func openChildDir(parent *os.Root, name string) (*os.Root, error) {
	if !validPathSegment(name) {
		return nil, ErrTree
	}
	pre, err := parent.Lstat(name)
	if err != nil || pre.Mode().Type() != fs.ModeDir {
		return nil, ErrTree
	}
	return openChildDirChecked(parent, name, pre)
}

func openChildDirChecked(parent *os.Root, name string, pre fs.FileInfo) (*os.Root, error) {
	f, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrTree
	}
	opened, statErr := f.Stat()
	closeErr := f.Close()
	if statErr != nil || closeErr != nil || opened.Mode().Type() != fs.ModeDir || !os.SameFile(pre, opened) {
		return nil, ErrTree
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, ErrTree
	}
	rootInfo, err := child.Stat(".")
	if err != nil || rootInfo.Mode().Type() != fs.ModeDir || !os.SameFile(opened, rootInfo) {
		child.Close()
		return nil, ErrTree
	}
	return child, nil
}

func openRegularChecked(parent *os.Root, name string, pre fs.FileInfo) (*os.File, error) {
	if !validPathSegment(name) || !pre.Mode().IsRegular() {
		return nil, ErrTree
	}
	f, err := parent.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrTree
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(pre, info) {
		f.Close()
		return nil, ErrTree
	}
	return f, nil
}

type treeComparator struct {
	ctx               context.Context
	zipFiles          map[string]*zip.File
	matched           map[string]struct{}
	walkEntries       int
	remainingExpanded int64
	zbuf              []byte
	fbuf              []byte
}

type subDirEntry struct {
	name string
	info fs.FileInfo
}

func (c *treeComparator) walk(dir *os.Root, prefix string, depth int) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if depth > maxDirDepth {
		return ErrTree
	}

	d, err := dir.Open(".")
	if err != nil {
		return ErrTree
	}
	var subdirs []subDirEntry
	for {
		if err := c.ctx.Err(); err != nil {
			d.Close()
			return err
		}
		entries, rerr := d.ReadDir(256)
		for _, entry := range entries {
			if err := c.ctx.Err(); err != nil {
				d.Close()
				return err
			}
			c.walkEntries++
			if c.walkEntries > maxWalkEntries {
				d.Close()
				return ErrTree
			}
			name := entry.Name()
			if !validPathSegment(name) {
				d.Close()
				return ErrTree
			}
			info, lerr := dir.Lstat(name)
			if lerr != nil {
				d.Close()
				return ErrTree
			}
			switch info.Mode().Type() {
			case fs.ModeDir:
				subdirs = append(subdirs, subDirEntry{name: name, info: info})
			case 0:
				rel := name
				if prefix != "" {
					rel = prefix + "/" + name
				}
				if err := c.compareFile(dir, name, rel, info); err != nil {
					d.Close()
					return err
				}
			default:
				d.Close()
				return ErrTree
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			d.Close()
			return ErrTree
		}
	}
	if err := d.Close(); err != nil {
		return ErrTree
	}

	for _, sub := range subdirs {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		if depth+1 > maxDirDepth {
			return ErrTree
		}
		child, err := openChildDirChecked(dir, sub.name, sub.info)
		if err != nil {
			return err
		}
		nextPrefix := sub.name
		if prefix != "" {
			nextPrefix = prefix + "/" + sub.name
		}
		werr := c.walk(child, nextPrefix, depth+1)
		cerr := child.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return ErrTree
		}
	}
	return nil
}

func (c *treeComparator) compareFile(dir *os.Root, name, rel string, info fs.FileInfo) error {
	zf, ok := c.zipFiles[rel]
	if !ok {
		return ErrMismatch
	}
	if _, dup := c.matched[rel]; dup {
		return ErrTree
	}

	f, err := openRegularChecked(dir, name, info)
	if err != nil {
		return err
	}
	defer f.Close()

	rc, err := zf.Open()
	if err != nil {
		return ErrArchive
	}
	compareErr := c.compareStreams(rc, f)
	closeErr := rc.Close()
	if compareErr != nil {
		return compareErr
	}
	if closeErr != nil {
		return ErrArchive
	}
	c.matched[rel] = struct{}{}
	return nil
}

func (c *treeComparator) compareStreams(zipR, fileR io.Reader) error {
	zeroReads := 0
	for {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		nWant := len(c.zbuf)
		if int64(nWant) > c.remainingExpanded+1 {
			nWant = int(c.remainingExpanded + 1)
		}
		zn, zerr := zipR.Read(c.zbuf[:nWant])
		if zerr != nil && zerr != io.EOF {
			return ErrArchive
		}
		if zn > 0 {
			zeroReads = 0
			if int64(zn) > c.remainingExpanded {
				return ErrArchive
			}
			c.remainingExpanded -= int64(zn)
			if err := c.readExactAndCompare(fileR, c.zbuf[:zn]); err != nil {
				return err
			}
		} else if zerr == nil {
			zeroReads++
			if zeroReads > 8 {
				return ErrArchive
			}
		}
		if zerr == io.EOF {
			if err := c.ctx.Err(); err != nil {
				return err
			}
			extra, ferr := fileR.Read(c.fbuf[:1])
			if extra > 0 {
				return ErrMismatch
			}
			if ferr == io.EOF {
				return nil
			}
			return ErrTree
		}
	}
}

func (c *treeComparator) readExactAndCompare(fileR io.Reader, want []byte) error {
	_, err := io.ReadFull(fileR, c.fbuf[:len(want)])
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return ErrMismatch
		}
		return ErrTree
	}
	if !bytes.Equal(want, c.fbuf[:len(want)]) {
		return ErrMismatch
	}
	return nil
}
