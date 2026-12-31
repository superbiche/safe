package reuse

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Resident is a local observation, never an install receipt. Keep it with
// the deployment record, outside the project. Subsequent comparisons read
// the live tree again, even if the package manager's marker is unchanged.
type Resident struct {
	SchemaVersion  int    `json:"schema_version"`
	Ecosystem      string `json:"ecosystem"`
	LockSHA256     string `json:"lock_sha256"`
	ManifestSHA256 string `json:"manifest_sha256"`
	Packages       int    `json:"packages"`
	Files          int    `json:"files"`
	// Profile is empty for a full tree. The two never compare equal.
	Profile string `json:"profile,omitempty"`
}

// ObserveResident inspects the installed tree using reuse's inventory and
// file set. No source discovery, git, copy, new trust, or prompt. The second
// result also identifies a matching baseline already held by safe.
// A caller relying on an npm occurrence must supply its lockfile location.
// Optional dependencies may legitimately be absent from an otherwise valid
// tree. Reuse itself has no such location requirement.
func ObserveResident(data, dir, eco string, lock []byte, requiredNPM ...string) (Resident, bool, error) {
	return observe(data, dir, eco, "", lock, requiredNPM, nil)
}

// Installation exposes the npm locations from the same manifest that
// produced the inventory. Reading the directory a second time could describe
// a different deployment. Never send these paths to the collection origin.
type Installation struct {
	Resident
	Known     bool
	Locations map[string]bool
}

func ObserveInstallation(data, dir, eco, profile string, lock []byte, requiredNPM ...string) (Installation, error) {
	if profile != "" && profile != Production {
		return Installation{}, errors.New("unsupported_inventory_profile")
	}
	var current Installation
	if eco == "npm" {
		current.Locations = map[string]bool{}
	}
	var err error
	current.Resident, current.Known, err = observe(data, dir, eco, profile, lock, requiredNPM, current.Locations)
	if err != nil {
		return Installation{}, err
	}
	return current, nil
}

func observe(data, dir, eco, profile string, lock []byte, requiredNPM []string, npmLocations map[string]bool) (Resident, bool, error) {
	var zero Resident
	dir, err := filepath.Abs(dir)
	if err == nil {
		dir, err = filepath.EvalSymlinks(dir)
	}
	if err != nil {
		return zero, false, errors.New("unavailable_project")
	}
	p := project{source: dir, target: dir, ecosystem: eco}
	switch eco {
	case "npm":
		p.ecosystem, p.tree, p.primary = "node", "node_modules", "package-lock.json"
		if locks := lockfilesIn(dir); len(locks) != 1 || locks[0] != p.primary {
			return zero, false, errors.New("ambiguous_node_lockfiles")
		}
	case "composer":
		p.tree, p.primary = "vendor", "composer.lock"
	default:
		return zero, false, errors.New("unsupported_inventory")
	}
	lockPath := dir + "/" + p.primary
	tree := dir + "/" + p.tree
	if info, err := os.Lstat(tree); err != nil || !info.IsDir() {
		return zero, false, errors.New("missing_installed_tree")
	}
	if info, err := os.Lstat(lockPath); err != nil || !info.Mode().IsRegular() {
		return zero, false, errors.New("missing_installed_lockfile")
	}
	expected := digest(lock)
	if sum, err := hashFile(lockPath); err != nil || sum != expected {
		return zero, false, errors.New("baseline_lockfile_mismatch")
	}
	recordPath, installed, err := installationRecord(tree, eco, profile)
	if err != nil {
		return zero, false, err
	}
	// Relais v1 compares npm package-locks and Composer, including nested
	// packages. Workspace/link layouts are rejected by the archive adapter.
	var c contents
	if profile == Production {
		if c, err = p.inspectProduction(lock, installed); err != nil {
			return zero, false, err
		}
	} else {
		if eco == "npm" && installed != nil {
			if _, _, err := p.verifyRecordedNPM(lock, installed, false); err != nil {
				return zero, false, err
			}
		}
		c = p.inspect([]string{p.tree})
	}
	if c.problem != "" {
		return zero, false, errors.New("installed_inventory_mismatch")
	}
	if eco != "npm" && len(requiredNPM) != 0 {
		return zero, false, errors.New("invalid_npm_target")
	}
	required := requiredNPM
	if eco == "composer" {
		var parsed composerLock
		err := readJSON(lockPath, &parsed)
		if profile == Production {
			parsed.Dev = nil // inspectProduction refused every one that is installed
		}
		if err != nil || len(parsed.Dev) > 0 && !c.dev || len(parsed.Packages)+len(parsed.Dev) != c.packages {
			return zero, false, errors.New("incomplete_composer_inventory")
		}
		if len(c.skipped) != 0 {
			return zero, false, errors.New("extra_vendor_entries")
		}
		if err := checkVendorOrigins(lock, installed, profile); err != nil {
			return zero, false, err
		}
		// The public archive observer covers standard vendor/name packages.
		// A lock plus generated files in vendor/composer cannot establish
		// that a package directory still contains any of its own bytes.
		for _, pkg := range slices.Concat(parsed.Packages, parsed.Dev) {
			required = append(required, pkg.Name)
		}
	}
	m, err := readManifest(c.base, c.items, c.caches)
	if err != nil || len(m.lines) == 0 {
		return zero, false, errors.New("unmeasured_resident_bytes")
	}
	if !m.matchesRecord(recordPath, installed) {
		return zero, false, errors.New("installed_inventory_changed")
	}
	if (len(required) != 0 || npmLocations != nil) && !m.measuredPackages(eco, required, npmLocations) {
		return zero, false, errors.New("unmeasured_target_occurrence")
	}
	if sum, err := hashFile(lockPath); err != nil || sum != expected {
		return zero, false, errors.New("installed_lockfile_changed")
	}
	result := Resident{SchemaVersion: 1, Ecosystem: eco, LockSHA256: expected, ManifestSHA256: m.sum(), Packages: c.packages, Files: len(m.lines), Profile: profile}
	if profile == Production {
		// A receipt of reuse does not say which profile it measured. Only an
		// explicit deployment baseline vouches for a partial tree.
		return result, false, nil
	}
	state, record, _ := compare(baselinePath(data+"/install/reuse", dir, p.ecosystem), m, expected, c.caches)
	return result, state == matched && record.Source == dir, nil
}

// Match only regular files in this measurement. A link or another copy of the
// same release cannot stand in for the expected file. The tree check already
// compared each installed package's identity with the lock.
func (m manifest) measuredPackages(eco string, locations []string, present map[string]bool) bool {
	missing := make(map[string]bool, len(locations))
	for _, path := range locations {
		missing[path] = true
	}
	for _, line := range m.lines {
		if strings.HasPrefix(line, "link ") {
			continue
		}
		_, rel, ok := strings.Cut(line, "  ./")
		if !ok {
			continue
		}
		if eco == "npm" {
			if dir, ok := strings.CutSuffix(rel, "/package.json"); ok {
				delete(missing, dir)
				if present != nil {
					present[dir] = true
				}
			}
		} else {
			vendor, rest, _ := strings.Cut(rel, "/")
			if name, _, ok := strings.Cut(rest, "/"); ok {
				delete(missing, vendor+"/"+name)
			}
		}
		if len(missing) == 0 && present == nil {
			return true
		}
	}
	return len(missing) == 0
}
