package reuse

import (
	"encoding/json"
	"errors"
	"strings"
)

// ComposerInstallGaps reports watched names that cannot be verified against
// a dist ZIP. Ambiguous inventories invalidate the entire comparison.
// Each remaining target still needs a file-by-file comparison.
func ComposerInstallGaps(lock, record []byte, targets map[string]string) (map[string]string, error) {
	var prod, dev, installed []json.RawMessage
	bad := errors.New("ambiguous_composer_inventory")
	if len(targets) == 0 || exactMembers(lock, map[string]any{"packages": &prod, "packages-dev": &dev}) != nil ||
		exactMembers(record, map[string]any{"packages": &installed}) != nil || installed == nil {
		return nil, bad
	}
	// Only read the name of an unrelated row. Local path repositories and
	// metapackages can legitimately carry different, or no, dist metadata.
	collect := func(rows []json.RawMessage) (map[string]json.RawMessage, error) {
		out := make(map[string]json.RawMessage)
		for _, raw := range rows {
			var name string
			if exactMembers(raw, map[string]any{"name": &name}) != nil || name == "" {
				return nil, bad
			}
			key := strings.ToLower(name)
			_, wanted := targets[key]
			if !wanted {
				continue
			}
			if _, duplicate := out[key]; duplicate || key != name {
				return nil, bad
			}
			out[key] = raw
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
	gaps := make(map[string]string)
	for name, version := range targets {
		var want, row packageOrigin
		if json.Unmarshal(locked[name], &want) != nil || json.Unmarshal(actual[name], &row) != nil ||
			want.version != version || row.version != version || want.dist.kind != "zip" ||
			want.dist.url == "" || want.dist.reference == "" {
			gaps[name] = "installed_inventory_mismatch"
			continue
		}
		// Composer's own namespace lives directly under vendor/composer.
		dir := "../" + name
		if rest, ok := strings.CutPrefix(name, "composer/"); ok {
			dir = "./" + rest
		}
		if row.location != dir || row.method != "dist" && row.method != "source" || row.dist != want.dist {
			gaps[name] = "composer_archive_mismatch"
		} else if row.method == "source" {
			gaps[name] = "unmeasured_source_install"
		}
	}
	return gaps, nil
}
