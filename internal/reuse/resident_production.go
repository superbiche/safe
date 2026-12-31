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

// ObserveProduction is ObserveResident for a deployment the caller explicitly
// declares production-only. The complete production set must be installed and
// nothing that only development needs. The second result is always false: the
// caller compares the observation with its own deployment baseline.
func ObserveProduction(data, dir, eco string, lock []byte, requiredNPM ...string) (Resident, bool, error) {
	return observe(data, dir, eco, Production, lock, requiredNPM)
}

func (p *project) inspectProduction(lock []byte) (contents, error) {
	if p.ecosystem == "node" {
		return p.inspectProductionNode(lock)
	}
	c := p.inspect([]string{p.tree})
	return c, p.checkProductionVendor(c, lock)
}

// checkProductionVendor adds to the ordinary checks of vendor what they leave
// open once development packages may be absent.
func (p *project) checkProductionVendor(c contents, lock []byte) error {
	vendor := p.source + "/vendor"
	raw, err := os.ReadFile(vendor + "/composer/installed.json")
	if err != nil {
		return errors.New("unreadable_composer_inventory")
	}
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
	if strictjson.RejectRepeatedMembers(lock) != nil || exactMembers(lock, map[string]any{"packages": &production, "packages-dev": &development}) != nil || production == nil || development == nil {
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

	dependencies, optional, peers map[string]string
	peersMeta                     map[string]struct {
		Optional bool `json:"optional"`
	}

	parent *npmPackage
	held   map[string]*npmPackage
}

func readNPMPackage(raw []byte) (*npmPackage, error) {
	n := &npmPackage{held: map[string]*npmPackage{}}
	return n, exactMembers(raw, map[string]any{
		"name": &n.name, "version": &n.version, "resolved": &n.resolved, "integrity": &n.integrity,
		"dev": &n.dev, "inBundle": &n.bundled,
		"dependencies": &n.dependencies, "optionalDependencies": &n.optional,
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

// complete says whether everything this installed package cannot do without is
// installed. A peer the lockfile does not have was not asked for.
func (n *npmPackage) complete() bool {
	for name := range n.dependencies {
		if _, optional := n.optional[name]; optional {
			continue
		}
		if found := n.find(name); found == nil || !found.present {
			return false
		}
	}
	for name := range n.peers {
		if _, optional := n.optional[name]; optional || n.peersMeta[name].Optional {
			continue
		}
		if found := n.find(name); found != nil && !found.present {
			return false
		}
	}
	return true
}

// lockedNPM reads the packages of a lockfile VerifyTree accepted.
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
		if n.name == "" {
			n.name = folder
		}
		packages = append(packages, n)
	}
	if root == nil {
		return nil, nil, errors.New("no project entry")
	}
	return root, packages, nil
}

// inspectProductionNode takes identities, origins, hidden entries and commands
// from the project lane's verifier, and the links inside packages from the
// check reuse makes. Neither says that a deselected package is really absent,
// nor that an absent one is needed by nothing installed: the lockfile's own
// graph does, whatever its flags claim.
func (p *project) inspectProductionNode(lock []byte) (contents, error) {
	var c contents
	mismatch := errors.New("installed_inventory_mismatch")
	report, err := projectlane.VerifyTree(lock, p.source, projectlane.Selection{Omit: []string{"dev", "optional"}})
	if err != nil {
		return c, errors.New("unsupported_npm_layout")
	}
	for _, problem := range report.Problems {
		// The caches of tools are neither checked nor measured, as in a full tree.
		name, _ := strings.CutPrefix(problem.Path, "node_modules/")
		if problem.Problem != projectlane.TreeHiddenNotAllowed || !slices.Contains(nodetree.Caches, name) {
			return c, mismatch
		}
	}
	root, packages, err := lockedNPM(lock)
	if err != nil {
		return c, errors.New("unsupported_npm_layout")
	}
	if err := p.checkHiddenOrigins(packages); err != nil {
		return c, err
	}

	omitted := map[string]bool{} // what reuse's check says of an absent development package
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
			missing := "missing " + n.name + "@" + n.version
			omitted[missing], omitted[missing+" in "+n.key] = true, true
		}
	}
	reached := map[*npmPackage]bool{root: true}
	for queue := []*npmPackage{root}; len(queue) > 0; {
		n := queue[0]
		queue = queue[1:]
		reach := func(to *npmPackage) {
			if to != nil && !reached[to] {
				reached[to] = true
				queue = append(queue, to)
			}
		}
		for _, names := range []map[string]string{n.dependencies, n.optional, n.peers} {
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
	if !root.complete() {
		return c, errors.New("incomplete_production_packages")
	}
	for _, n := range packages {
		switch {
		case !n.present:
		case !reached[n]:
			return c, errors.New("development_packages_installed")
		case !n.complete():
			return c, errors.New("incomplete_production_packages")
		}
	}

	dirs := []string{p.tree}
	checked, err := nodetree.Check(nodetree.Options{
		Lockfile: p.source + "/" + p.primary, Source: p.source, Target: p.target, Modules: dirs, Exclude: nodetree.Caches,
	})
	if err != nil {
		return c, mismatch
	}
	for _, problem := range checked.Problems {
		if !omitted[problem] {
			return c, mismatch
		}
	}
	c = contents{dirs: dirs, base: p.source, packages: checked.Installed, format: checked.Format}
	c.items, c.skipped = p.moduleItems(dirs)
	return c, nil
}

// checkHiddenOrigins requires npm's record of the tree, which every npm install
// writes: without it nothing says where the packages came from. The verifier
// compared the installed ones; a record of an absent package must agree too.
func (p *project) checkHiddenOrigins(packages []*npmPackage) error {
	raw, err := os.ReadFile(p.source + "/node_modules/.package-lock.json")
	if err != nil {
		return errors.New("missing_npm_install_record")
	}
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
		if err != nil || record.version != n.version || record.resolved != n.resolved || record.integrity != n.integrity {
			return errors.New("installed_inventory_mismatch")
		}
	}
	return nil
}
