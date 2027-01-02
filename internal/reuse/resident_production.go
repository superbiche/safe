package reuse

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/nodetree"
	"github.com/superbiche/safe/internal/projectlane"
	"github.com/superbiche/safe/internal/strictjson"
)

// Production is the profile of a tree installed without the packages that only
// development needs (npm --omit=dev, composer --no-dev).
const Production = "production"

// ProductionLegacyPeers identifies npm --omit=dev --legacy-peer-deps.
// Only an explicit deployment record selects this peer resolution mode.
const ProductionLegacyPeers = "production-legacy-peers"

// ValidProfile checks the scope of a deployment observation. The empty
// profile is a full installation.
func ValidProfile(eco, profile string) bool {
	return profile == "" || profile == Production || eco == "npm" && profile == ProductionLegacyPeers
}

// ObserveProduction is ObserveResident for a deployment the caller explicitly
// declares production-only. The complete production set must be installed and
// nothing that only development needs. The second result is always false: the
// caller compares the observation with its own deployment baseline.
func ObserveProduction(data, dir, eco string, lock []byte, requiredNPM ...string) (Resident, bool, error) {
	return observe(data, dir, eco, Production, lock, requiredNPM, nil)
}

func (p *project) inspectProduction(lock, record []byte, profile string) (contents, error) {
	if p.ecosystem == "node" {
		return p.inspectProductionNode(lock, record, profile)
	}
	c := p.inspect([]string{p.tree})
	return c, p.checkProductionVendor(c, lock, record)
}

// checkProductionVendor adds to the ordinary checks of vendor what they leave
// open once development packages may be absent.
func (p *project) checkProductionVendor(c contents, lock, raw []byte) error {
	vendor := p.source + "/vendor"
	// Absent, null or misspelled is not an answer: Composer always writes it.
	var dev *bool
	var devNames []string
	var installed []composerPackage
	if exactMembers(raw, map[string]any{"dev": &dev, "dev-package-names": &devNames, "packages": &installed}) != nil || dev == nil {
		return errors.New("ambiguous_composer_inventory")
	}
	if *dev || c.dev || len(devNames) != 0 {
		return errors.New("development_packages_installed")
	}
	type locked struct {
		Name string   `json:"name"`
		Bin  binaries `json:"bin"`
	}
	var production, development []locked
	if strictjson.FoldedDocument(lock, composerExtra) != nil || exactMembers(lock, map[string]any{"packages": &production, "packages-dev": &development}) != nil || production == nil || development == nil {
		return errors.New("ambiguous_composer_lockfile")
	}
	names := map[string]bool{}
	for _, pkg := range slices.Concat(production, development) {
		if name := strings.ToLower(pkg.Name); name == "" || names[name] {
			return errors.New("ambiguous_composer_lockfile")
		} else {
			names[name] = true
		}
	}
	clear(names)
	for _, pkg := range installed {
		if name := strings.ToLower(pkg.Name); names[name] {
			return errors.New("ambiguous_composer_inventory")
		} else {
			names[name] = true
		}
	}
	// vendor/composer is measured whole. Composer writes only files there, so
	// a directory is a package of the vendor "composer", listed or left over.
	entries, err := os.ReadDir(vendor + "/composer")
	if err != nil {
		return errors.New("unreadable_composer_inventory")
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() && !slices.Contains(c.items, "composer/"+entry.Name()) {
			return errors.New("extra_vendor_entries")
		}
	}
	// vendor/bin is measured whole too: no command of a development package.
	commands := map[string]bool{}
	for _, pkg := range development {
		for _, file := range pkg.Bin {
			commands[filepath.Base(file)] = true
		}
	}
	for _, pkg := range production {
		for _, file := range pkg.Bin {
			delete(commands, filepath.Base(file))
		}
	}
	for command := range commands {
		if exists(vendor + "/bin/" + command) {
			return errors.New("development_packages_installed")
		}
	}
	return nil
}

// binaries is Composer's "bin": one path or a list of them.
type binaries []string

func (b *binaries) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*b = binaries{one}
		return nil
	}
	return json.Unmarshal(raw, (*[]string)(b))
}

// exactMembers decodes members by their exact names and refuses another
// spelling of them. An absent member leaves its destination as it is.
func exactMembers(raw []byte, into map[string]any) error {
	members, err := strictjson.ParseObject(raw)
	if err != nil {
		return err
	}
	for name, dest := range into {
		if err := strictjson.RejectVariants(members, name); err != nil {
			return err
		}
		if value, ok := members[name]; ok {
			if err := json.Unmarshal(value, dest); err != nil {
				return err
			}
		}
	}
	return nil
}

// npmPackage is one folder of the lockfile, linked to the package whose
// node_modules holds it. The project itself is the one without a parent.
type npmPackage struct {
	key, name                    string
	version, resolved, integrity string
	dev, bundled, present        bool
	optionalOnly, devOptional    bool
	entry                        json.RawMessage

	dependencies, optional, peers, development map[string]string
	peersMeta                                  map[string]struct {
		Optional bool `json:"optional"`
	}

	parent *npmPackage
	held   map[string]*npmPackage
}

func readNPMPackage(raw []byte) (*npmPackage, error) {
	n := &npmPackage{held: map[string]*npmPackage{}, entry: raw}
	return n, exactMembers(raw, map[string]any{
		"name": &n.name, "version": &n.version, "resolved": &n.resolved, "integrity": &n.integrity,
		"dev": &n.dev, "inBundle": &n.bundled,
		"optional": &n.optionalOnly, "devOptional": &n.devOptional,
		"dependencies": &n.dependencies, "optionalDependencies": &n.optional, "devDependencies": &n.development,
		"peerDependencies": &n.peers, "peerDependenciesMeta": &n.peersMeta,
	})
}

// find resolves a dependency as Node does: the nearest folder upward.
func (n *npmPackage) find(name string) *npmPackage {
	for ; n != nil; n = n.parent {
		if found := n.held[name]; found != nil {
			return found
		}
	}
	return nil
}

// required checks all mandatory edges in the selected install mode. An
// optional dependency wins over the same name in dependencies. A peer the
// lockfile does not have was not requested.
func (n *npmPackage) required(legacyPeers bool, check func(*npmPackage) bool) bool {
	for name := range n.dependencies {
		if _, optional := n.optional[name]; optional {
			continue
		}
		if found := n.find(name); found == nil || !check(found) {
			return false
		}
	}
	if legacyPeers {
		return true
	}
	for name := range n.peers {
		if _, optional := n.optional[name]; optional || n.peersMeta[name].Optional {
			continue
		}
		if found := n.find(name); found != nil && !check(found) {
			return false
		}
	}
	return true
}

// lockedNPM links the ordinary node_modules locations of an npm lock.
func lockedNPM(raw []byte) (root *npmPackage, packages []*npmPackage, err error) {
	var entries map[string]json.RawMessage
	if err := exactMembers(raw, map[string]any{"packages": &entries}); err != nil {
		return nil, nil, err
	}
	byKey := map[string]*npmPackage{}
	// Sorted, a folder comes before what it holds.
	for _, key := range slices.Sorted(maps.Keys(entries)) {
		n, err := readNPMPackage(entries[key])
		if err != nil {
			return nil, nil, err
		}
		n.key, byKey[key] = key, n
		if key == "" {
			root = n
			continue
		}
		above, folder := "", strings.TrimPrefix(key, "node_modules/")
		if i := strings.LastIndex(key, "/node_modules/"); i >= 0 {
			above, folder = key[:i], key[i+len("/node_modules/"):]
		}
		n.parent = byKey[above]
		if n.parent == nil {
			return nil, nil, errors.New("a package nested in none")
		}
		n.parent.held[folder] = n
		packages = append(packages, n)
	}
	if root == nil {
		return nil, nil, errors.New("no project entry")
	}
	return root, packages, nil
}

// The project lane checks identities, origins, hidden entries and commands.
// Also check the origins that npm recorded for packages it did not install.
func (p *project) verifyRecordedNPM(lock, record []byte, profile string) (*npmPackage, []*npmPackage, error) {
	omit := []string{"optional"}
	if profile != "" {
		omit = append(omit, "dev")
	}
	mismatch := errors.New("installed_inventory_mismatch")
	report, err := projectlane.VerifyTree(lock, p.source, projectlane.Selection{Omit: omit, LegacyPeers: profile == ProductionLegacyPeers})
	if err != nil {
		return nil, nil, errors.New("unsupported_npm_layout")
	}
	for _, problem := range report.Problems {
		// The caches of tools are neither checked nor measured, as in a full tree.
		name, _ := strings.CutPrefix(problem.Path, "node_modules/")
		if problem.Problem != projectlane.TreeHiddenNotAllowed || !slices.Contains(nodetree.Caches, name) {
			return nil, nil, mismatch
		}
	}
	root, packages, err := lockedNPM(lock)
	if err != nil {
		return nil, nil, errors.New("unsupported_npm_layout")
	}
	return root, packages, checkHiddenOrigins(packages, record)
}

// npmReachable includes optional edges and bundled descendants. It follows
// peer edges only when the deployment uses npm's standard resolution.
func npmReachable(legacy bool, queue ...*npmPackage) map[*npmPackage]bool {
	reached := make(map[*npmPackage]bool, len(queue))
	for _, n := range queue {
		reached[n] = true
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		reach := func(to *npmPackage) {
			if to != nil && !reached[to] {
				reached[to] = true
				queue = append(queue, to)
			}
		}
		edges := []map[string]string{n.dependencies, n.optional}
		if !legacy {
			edges = append(edges, n.peers)
		}
		for _, names := range edges {
			for name := range names {
				reach(n.find(name))
			}
		}
		for _, child := range n.held {
			if child.bundled { // it came in the archive of its parent
				reach(child)
			}
		}
	}
	return reached
}

// A deselected package must really be absent and nothing installed may need
// it. Check the dependency graph as well as npm's flags.
func (p *project) inspectProductionNode(lock, record []byte, profile string) (contents, error) {
	var c contents
	mismatch := errors.New("installed_inventory_mismatch")
	root, packages, err := p.verifyRecordedNPM(lock, record, profile)
	if err != nil {
		return c, err
	}

	omitted := map[string]bool{}
	for _, n := range packages {
		_, err := os.Lstat(p.source + "/" + n.key)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return c, mismatch
		}
		n.present = err == nil
		switch {
		case n.present && n.dev:
			return c, errors.New("development_packages_installed")
		case n.dev:
			omitted[n.key] = true
		}
	}
	legacy := profile == ProductionLegacyPeers
	reached := npmReachable(legacy, root)
	installed := func(n *npmPackage) bool { return n.present }
	if !root.required(legacy, installed) {
		return c, errors.New("incomplete_production_packages")
	}
	for _, n := range packages {
		switch {
		case !n.present:
		case !reached[n]:
			return c, errors.New("development_packages_installed")
		case !n.required(legacy, installed):
			return c, errors.New("incomplete_production_packages")
		}
	}

	dirs := []string{p.tree}
	checked, err := nodetree.CheckNPMDeployment(nodetree.Options{
		Lockfile: p.source + "/" + p.primary, Source: p.source, Target: p.target, Modules: dirs, Exclude: nodetree.Caches,
	}, omitted)
	if err != nil || len(checked.Problems) != 0 {
		return c, mismatch
	}
	c = contents{dirs: dirs, base: p.source, packages: checked.Installed, format: checked.Format}
	c.items, c.skipped = p.moduleItems(dirs)
	return c, nil
}

func checkHiddenOrigins(packages []*npmPackage, raw []byte) error {
	var records map[string]json.RawMessage
	if exactMembers(raw, map[string]any{"packages": &records}) != nil {
		return errors.New("installed_inventory_mismatch")
	}
	for _, n := range packages {
		raw, ok := records[n.key]
		if !ok {
			continue
		}
		record, err := readNPMPackage(raw)
		if err != nil || record.name != n.name || record.version != n.version || record.bundled != n.bundled ||
			record.resolved != n.resolved || record.integrity != n.integrity {
			return errors.New("installed_inventory_mismatch")
		}
	}
	return nil
}
