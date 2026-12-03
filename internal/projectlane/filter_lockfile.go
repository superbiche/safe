package projectlane

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/superbiche/safe/internal/privtrust"
	"github.com/superbiche/safe/internal/strictjson"
)

// FilterScanSchema is the schema version of project-filter-lockfile's output.
const FilterScanSchema = 1

// FilterScanResult reports whether private-registry entries were stripped from
// the lockfile and manifest copy written for the post-publication scan.
type FilterScanResult struct {
	SchemaVersion int  `json:"schema_version"`
	Filtered      bool `json:"filtered"`
	Omitted       int  `json:"omitted"`
}

// FilterForScan inspects lockPath (and optional manifestPath) against private.
// When any lockfile occurrence is private (or covered by a private artifact) or
// any manifest/root entry carries a private name, it writes filtered copies of
// package-lock.json and package.json into outDir omitting every private entry
// and everything covered by a private artifact, so that a scanner that sends
// identities off the machine (osv-scanner, npm audit) is given no private
// identity. The SBOM stage takes the same copies in place of their originals;
// it is read by local tools only, and its other files are staged as they are.
func FilterForScan(lockPath, manifestPath, outDir string, private *privtrust.View) (FilterScanResult, error) {
	out := FilterScanResult{SchemaVersion: FilterScanSchema}
	if private == nil {
		return out, nil
	}
	graph, err := LoadGraph(lockPath, Hosts{Private: private})
	if err != nil {
		return out, fmt.Errorf("load lockfile graph: %w", err)
	}
	byPath := indexByPath(graph)
	omittedPaths := map[string]bool{}
	omittedNames := map[string]bool{}
	for _, occ := range graph.Occurrences {
		omit := occ.PrivateLane != "" || isPrivateAnyCase(private, occ.Name) || isPrivateAnyCase(private, occ.Alias)
		if !omit && occ.covered() {
			if root, ok := coveringRoot(graph.Occurrences, byPath, occ.Path); ok {
				cover := graph.Occurrences[root]
				if cover.PrivateLane != "" || isPrivateAnyCase(private, cover.Name) || isPrivateAnyCase(private, cover.Alias) {
					omit = true
				}
			}
		}
		if omit {
			omittedPaths[occ.Path] = true
			if occ.Name != "" {
				omittedNames[occ.Name] = true
			}
			if occ.Alias != "" {
				omittedNames[occ.Alias] = true
			}
		}
	}

	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		return out, fmt.Errorf("read lockfile: %w", err)
	}
	if err := strictjson.RejectRepeatedMembers(rawLock); err != nil {
		return out, fmt.Errorf("lockfile: %w", err)
	}
	var lockDoc map[string]any
	if err := json.Unmarshal(rawLock, &lockDoc); err != nil || lockDoc == nil {
		return out, fmt.Errorf("decode lockfile: expected JSON object")
	}

	var manifestDoc map[string]any
	manifestChanged := false
	if manifestPath != "" {
		rawManifest, err := os.ReadFile(manifestPath)
		if err != nil {
			return out, fmt.Errorf("read manifest: %w", err)
		}
		if err := strictjson.RejectRepeatedMembers(rawManifest); err != nil {
			return out, fmt.Errorf("manifest: %w", err)
		}
		if err := json.Unmarshal(rawManifest, &manifestDoc); err != nil || manifestDoc == nil {
			return out, fmt.Errorf("decode manifest: expected JSON object")
		}
		manifestChanged = scrubManifestMap(manifestDoc, private, omittedNames)
	}

	lockChanged := scrubLockDoc(lockDoc, private, omittedPaths, omittedNames)
	if len(omittedPaths) == 0 && !lockChanged && !manifestChanged {
		return out, nil
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return out, fmt.Errorf("create scan stage dir: %w", err)
	}
	lockBytes, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		return out, fmt.Errorf("encode filtered lockfile: %w", err)
	}
	lockBytes = append(lockBytes, '\n')
	if err := os.WriteFile(filepath.Join(outDir, "package-lock.json"), lockBytes, 0o600); err != nil {
		return out, fmt.Errorf("write filtered lockfile: %w", err)
	}
	if manifestDoc != nil {
		manBytes, err := json.MarshalIndent(manifestDoc, "", "  ")
		if err != nil {
			return out, fmt.Errorf("encode filtered manifest: %w", err)
		}
		manBytes = append(manBytes, '\n')
		if err := os.WriteFile(filepath.Join(outDir, "package.json"), manBytes, 0o600); err != nil {
			return out, fmt.Errorf("write filtered manifest: %w", err)
		}
	}

	out.Filtered = true
	out.Omitted = len(omittedPaths)
	return out, nil
}

func isPrivateAnyCase(view *privtrust.View, name string) bool {
	if view == nil || name == "" {
		return false
	}
	return view.Match("npm", name).Lane != "none" || view.Match("npm", strings.ToLower(name)).Lane != "none"
}

func pathHasPrivateSegment(view *privtrust.View, p string) bool {
	for _, name := range pathNames(p) {
		if isPrivateAnyCase(view, name) {
			return true
		}
	}
	return false
}

func scrubLockDoc(doc map[string]any, private *privtrust.View, omittedPaths, omittedNames map[string]bool) bool {
	changed := false
	if name, ok := doc["name"].(string); ok && isPrivateAnyCase(private, name) {
		doc["name"] = "safe-scan-root"
		changed = true
	}
	if pkgs, ok := doc["packages"].(map[string]any); ok {
		for k, v := range pkgs {
			if k != "" && (omittedPaths[k] || pathHasPrivateSegment(private, k)) {
				delete(pkgs, k)
				omittedPaths[k] = true
				changed = true
				continue
			}
			if entry, ok := v.(map[string]any); ok {
				if k == "" {
					if scrubManifestMap(entry, private, omittedNames) {
						changed = true
					}
				} else if scrubDepSections(entry, private, omittedNames) {
					changed = true
				}
			}
		}
	}
	if legacy, ok := doc["dependencies"].(map[string]any); ok {
		if scrubLegacyDeps(legacy, private, omittedNames) {
			changed = true
		}
	}
	return changed
}

func scrubLegacyDeps(deps map[string]any, private *privtrust.View, omittedNames map[string]bool) bool {
	changed := false
	for k, v := range deps {
		if isPrivateAnyCase(private, k) || omittedNames[k] {
			delete(deps, k)
			changed = true
			continue
		}
		if entry, ok := v.(map[string]any); ok {
			if req, ok := entry["requires"].(map[string]any); ok {
				for rk := range req {
					if isPrivateAnyCase(private, rk) || omittedNames[rk] {
						delete(req, rk)
						changed = true
					}
				}
			}
			if nested, ok := entry["dependencies"].(map[string]any); ok {
				if scrubLegacyDeps(nested, private, omittedNames) {
					changed = true
				}
			}
		}
	}
	return changed
}

func scrubManifestMap(doc map[string]any, private *privtrust.View, omittedNames map[string]bool) bool {
	changed := false
	if name, ok := doc["name"].(string); ok && isPrivateAnyCase(private, name) {
		doc["name"] = "safe-scan-root"
		changed = true
	}
	if scrubDepSections(doc, private, omittedNames) {
		changed = true
	}
	if ov, ok := doc["overrides"].(map[string]any); ok {
		if scrubOverrides(ov, private, omittedNames) {
			changed = true
		}
	}
	return changed
}

func scrubDepSections(obj map[string]any, private *privtrust.View, omittedNames map[string]bool) bool {
	changed := false
	for _, sec := range []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta"} {
		m, ok := obj[sec].(map[string]any)
		if !ok {
			continue
		}
		for k, v := range m {
			if isPrivateAnyCase(private, k) || omittedNames[k] || specNamesPrivate(v, private) {
				delete(m, k)
				changed = true
			}
		}
	}
	for _, sec := range []string{"bundleDependencies", "bundledDependencies"} {
		arr, ok := obj[sec].([]any)
		if !ok {
			continue
		}
		kept := make([]any, 0, len(arr))
		for _, item := range arr {
			if s, ok := item.(string); ok && (isPrivateAnyCase(private, s) || omittedNames[s]) {
				changed = true
				continue
			}
			kept = append(kept, item)
		}
		if len(kept) != len(arr) {
			obj[sec] = kept
		}
	}
	return changed
}

func scrubOverrides(ov map[string]any, private *privtrust.View, omittedNames map[string]bool) bool {
	changed := false
	for k, v := range ov {
		_, keyName, _ := ClassifyArg(k)
		if isPrivateAnyCase(private, k) || isPrivateAnyCase(private, keyName) || omittedNames[k] || omittedNames[keyName] || specNamesPrivate(v, private) {
			delete(ov, k)
			changed = true
			continue
		}
		if sub, ok := v.(map[string]any); ok {
			if scrubOverrides(sub, private, omittedNames) {
				changed = true
			}
		}
	}
	return changed
}

func specNamesPrivate(v any, private *privtrust.View) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	if strings.HasPrefix(s, "npm:") {
		_, targetName, _ := ClassifyArg(strings.TrimPrefix(s, "npm:"))
		return isPrivateAnyCase(private, targetName)
	}
	return false
}
