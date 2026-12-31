package reuse

import (
	"encoding/json"
	"errors"
	"strings"
)

// ComposerSourceInstalls checks the requested installation records and
// identifies source checkouts that cannot be measured against a dist ZIP.
// Lock parsing and the file-by-file comparison with each staged distribution
// are separate requirements. No whole-tree baseline is read or written.
func ComposerSourceInstalls(lock, record []byte, targets map[string]string) (map[string]bool, error) {
	var prod, dev, installed []json.RawMessage
	bad := errors.New("ambiguous_composer_inventory")
	if len(targets) == 0 || exactMembers(lock, map[string]any{"packages": &prod, "packages-dev": &dev}) != nil ||
		exactMembers(record, map[string]any{"packages": &installed}) != nil {
		return nil, bad
	}
	// Only read the name of an unrelated row. Local path repositories and
	// metapackages can legitimately carry different, or no, dist metadata.
	collect := func(rows []json.RawMessage) (map[string]packageOrigin, error) {
		out := make(map[string]packageOrigin)
		for _, raw := range rows {
			var name string
			if exactMembers(raw, map[string]any{"name": &name}) != nil || name == "" {
				return nil, bad
			}
			key := strings.ToLower(name)
			version, wanted := targets[key]
			if !wanted {
				continue
			}
			if _, duplicate := out[key]; duplicate || key != name {
				return nil, bad
			}
			var row packageOrigin
			if json.Unmarshal(raw, &row) != nil || row.version != version || row.dist.kind != "zip" ||
				row.dist.url == "" || row.dist.reference == "" {
				return nil, errors.New("installed_inventory_mismatch")
			}
			out[key] = row
		}
		if len(out) != len(targets) {
			return nil, errors.New("installed_inventory_mismatch")
		}
		return out, nil
	}
	locked, err := collect(append(prod, dev...))
	if err != nil {
		return nil, err
	}
	actual, err := collect(installed)
	if err != nil {
		return nil, err
	}
	source := make(map[string]bool)
	for name, row := range actual {
		// Composer's own namespace lives directly under vendor/composer.
		dir := "../" + name
		if rest, ok := strings.CutPrefix(name, "composer/"); ok {
			dir = "./" + rest
		}
		if row.location != dir || row.method != "dist" && row.method != "source" || row.dist != locked[name].dist {
			return nil, errors.New("composer_archive_mismatch")
		}
		if row.method == "source" {
			source[name] = true
		}
	}
	return source, nil
}
