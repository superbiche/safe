package reuse

import (
	"errors"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/jsonfile"
	"github.com/superbiche/safe/internal/strictjson"
)

// Composer passes a package's extra data to its consumers unchanged. For
// example, Laravel aliases PDF and Pdf can coexist. Only keys within those
// maps are case-sensitive. The package fields and dist identity still fold.
func composerExtra(path []any) bool {
	if len(path) < 3 || (path[0] != "packages" && path[0] != "packages-dev") || path[2] != "extra" {
		return false
	}
	_, indexed := path[1].(int)
	return indexed
}

// A full npm tree can predate the hidden lock. If npm did write it, any
// contradiction matters. Production observations need it to check omissions.
func installationRecord(tree, eco, profile string) (string, []byte, error) {
	rel, file, limit := "node_modules/.package-lock.json", tree+"/.package-lock.json", int64(256<<20)
	unreadable := errors.New("installed_inventory_mismatch")
	if eco == "composer" {
		if info, err := os.Lstat(tree + "/composer"); err != nil || !info.IsDir() {
			return "", nil, errors.New("missing_composer_inventory")
		}
		rel, file, limit = "composer/installed.json", tree+"/composer/installed.json", 32<<20
		unreadable = errors.New("unreadable_composer_inventory")
	}
	info, err := os.Lstat(file)
	if eco == "npm" && errors.Is(err, os.ErrNotExist) {
		if profile != "" {
			return "", nil, errors.New("missing_npm_install_record")
		}
		return rel, nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return "", nil, unreadable
	}
	raw, err := jsonfile.ReadRegular(file)
	if err != nil || int64(len(raw)) > limit {
		return "", nil, unreadable
	}
	if eco == "composer" {
		if strictjson.FoldedDocument(raw, composerExtra) != nil {
			return "", nil, errors.New("ambiguous_composer_inventory")
		}
	} else if strictjson.RejectRepeatedMembers(raw) != nil || strictjson.ExactDocument(raw) != nil {
		return "", nil, unreadable
	}
	return rel, raw, nil
}

type composerDist struct{ kind, url, reference, shasum string }

func (d *composerDist) UnmarshalJSON(raw []byte) error {
	return exactMembers(raw, map[string]any{"type": &d.kind, "url": &d.url, "reference": &d.reference, "shasum": &d.shasum})
}

type packageOrigin struct {
	name, version, method, location string
	dist                            composerDist
}

func (o *packageOrigin) UnmarshalJSON(raw []byte) error {
	return exactMembers(raw, map[string]any{"name": &o.name, "version": &o.version, "dist": &o.dist, "installation-source": &o.method, "install-path": &o.location})
}

// Matching name and version do not identify the archive. Composer can fall
// back to a source checkout even when the lock also advertises a dist. The
// archive adapter requires a public dist for every Relais input. Keep the
// lower-level inventory usable for a tree with no dist in either document.
func checkVendorOrigins(lock, record []byte, profile string) error {
	var prod, dev, installed []packageOrigin
	if strictjson.FoldedDocument(lock, composerExtra) != nil || exactMembers(lock, map[string]any{"packages": &prod, "packages-dev": &dev}) != nil {
		return errors.New("ambiguous_composer_lockfile")
	}
	if exactMembers(record, map[string]any{"packages": &installed}) != nil {
		return errors.New("ambiguous_composer_inventory")
	}
	if profile == Production {
		dev = nil
	}
	want := map[string]packageOrigin{}
	for _, pkg := range slices.Concat(prod, dev) {
		if _, ok := want[pkg.name]; ok || pkg.name == "" {
			return errors.New("ambiguous_composer_lockfile")
		}
		want[pkg.name] = pkg
	}
	for _, pkg := range installed {
		target, ok := want[pkg.name]
		if !ok || pkg.version != target.version || path.IsAbs(pkg.location) || path.Join("composer", pkg.location) != pkg.name {
			return errors.New("installed_inventory_mismatch")
		}
		if pkg.dist != target.dist || (target.dist != (composerDist{}) || pkg.method != "") && pkg.method != "dist" {
			return errors.New("composer_archive_mismatch")
		}
		delete(want, pkg.name)
	}
	if len(want) != 0 {
		return errors.New("installed_inventory_mismatch")
	}
	return nil
}

// Ensure the installation record checked above is the one in the manifest.
// A record created or replaced during measurement invalidates the result.
func (m manifest) matchesRecord(rel string, raw []byte) bool {
	for _, line := range m.lines {
		sum, file, _ := strings.Cut(line, "  ./")
		if file == rel {
			return raw != nil && sum == digest(raw)
		}
	}
	return raw == nil
}
