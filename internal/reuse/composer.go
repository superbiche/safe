package reuse

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/superbiche/safe/internal/linkpath"
)

// The caches that a tool writes inside an installed Composer package. The
// directory is copied, as Composer made it, and what a run wrote in it is not:
// it is no dependency, and a coverage run in the source must not read as a
// changed tree.
var composerCaches = []string{"pestphp/pest/.temp"}

type composerPackage struct {
	Name        string  `json:"name"`
	Version     string  `json:"version"`
	Type        string  `json:"type"`
	InstallPath *string `json:"install-path"`
}

type composerLock struct {
	Packages []composerPackage `json:"packages"`
	Dev      []composerPackage `json:"packages-dev"`
}

// inventory is vendor/composer/installed.json, what Composer says it installed.
type inventory struct {
	Packages *[]composerPackage `json:"packages"`
	Dev      bool               `json:"dev"`
}

func readJSON(path string, into any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

// readInventory has no packages for a document of another format.
func readInventory(vendor string) (inventory, error) {
	var inv inventory
	err := readJSON(vendor+"/composer/installed.json", &inv)
	if _, other := errors.AsType[*json.UnmarshalTypeError](err); other {
		return inventory{}, nil
	}
	return inv, err
}

// difference compares the inventory with the lockfile. Packages for
// development count when the source was installed with them.
func (inv inventory) difference(lock composerLock) string {
	want, have := map[string]bool{}, map[string]bool{}
	packages := lock.Packages
	if inv.Dev {
		packages = append(slices.Clone(packages), lock.Dev...)
	}
	for _, p := range packages {
		want[p.Name+"@"+p.Version] = true
	}
	for _, p := range *inv.Packages {
		have[p.Name+"@"+p.Version] = true
	}
	return firsts(append(missingFrom(want, have, "missing "), missingFrom(have, want, "not in the lockfile: ")...))
}

func missingFrom(want, have map[string]bool, label string) []string {
	var list []string
	for name := range want {
		if !have[name] {
			list = append(list, label+name)
		}
	}
	slices.Sort(list)
	return list
}

// firsts shows five of a list, and how many more there are.
func firsts(list []string) string {
	text := strings.Join(list[:min(5, len(list))], ", ")
	if len(list) > 5 {
		text += fmt.Sprintf(" (+%d more)", len(list)-5)
	}
	return text
}

// vendorProblem is the first reason vendor is not the complete installed tree
// of the project's lockfile, once it is at <target>/vendor, or nothing. It is
// asked of the source before the copy and of the copy before it is published.
func (p *project) vendorProblem(vendor string) string {
	if !isFile(vendor + "/composer/installed.json") {
		return "vendor/composer/installed.json is missing"
	}
	mismatch := "the inventory does not match the lockfile (%s)"
	inv, err := readInventory(vendor)
	var lock composerLock
	if err != nil || readJSON(p.target+"/composer.lock", &lock) != nil {
		return fmt.Sprintf(mismatch, "installed.json or composer.lock is not readable JSON")
	}
	if inv.Packages == nil {
		return fmt.Sprintf(mismatch, "installed.json is not in the Composer 2 format")
	}
	if difference := inv.difference(lock); difference != "" {
		return fmt.Sprintf(mismatch, difference)
	}
	for _, pkg := range *inv.Packages {
		if pkg.Type == "metapackage" {
			continue
		}
		if pkg.InstallPath == nil || *pkg.InstallPath == "" {
			return fmt.Sprintf("package %s has no install path", pkg.Name)
		}
		path := filepath.Join(vendor, "composer", *pkg.InstallPath)
		info, err := os.Lstat(path)
		if !within(path, vendor) || err != nil || !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Sprintf("package directory %s is missing or outside vendor/", *pkg.InstallPath)
		}
		for dir := filepath.Dir(path); within(dir, vendor); dir = filepath.Dir(dir) {
			if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
				return fmt.Sprintf("package directory %s is reached through a link", *pkg.InstallPath)
			}
		}
	}
	for _, name := range []string{"autoload.php", "composer/autoload_real.php"} {
		if info, err := os.Lstat(vendor + "/" + name); err != nil || !info.Mode().IsRegular() {
			return fmt.Sprintf("vendor/%s is missing (the tree cannot autoload)", name)
		}
	}
	links := linkpath.New(map[string]string{p.target + "/vendor": vendor})
	for _, item := range vendorItems(vendor, inv) {
		if problem := p.vendorLinks(links, vendor, item); problem != "" {
			return problem
		}
	}
	return ""
}

// vendorLinks checks the links below one copied item. A link stays inside
// vendor/, or reaches a path of the project (a Composer path repository) that
// is the same package here. Anything else would dangle or lead elsewhere.
func (p *project) vendorLinks(links *linkpath.Resolver, vendor, item string) string {
	problem := ""
	filepath.WalkDir(vendor+"/"+item, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.Type()&os.ModeSymlink == 0 {
			// What cannot be read cannot be hashed either: the manifest says it.
			return nil
		}
		dest, _ := os.Readlink(path)
		where := strings.TrimPrefix(path, vendor+"/")
		// Where the text of the link seems to lead, and where it does: another
		// link on its way can take it elsewhere.
		resolved := filepath.Join(p.target, "vendor", filepath.Dir(where), dest)
		inside := within(resolved, p.target+"/vendor")
		real, lost := links.Follow(p.target + "/vendor/" + where)
		link, rel := fmt.Sprintf("symlink vendor/%s -> %s", where, dest), strings.TrimPrefix(real, p.target+"/")
		switch {
		case filepath.IsAbs(dest) || !within(resolved, p.target):
			problem = link + " points outside the project"
		case lost != nil && !errors.Is(lost, fs.ErrNotExist):
			problem = fmt.Sprintf("%s cannot be followed (%v)", link, lost)
		case !within(real, p.target):
			problem = link + " leads outside the project through another link"
		case inside:
			return nil
		case lost != nil:
			problem = link + " would dangle here (" + strings.TrimPrefix(resolved, p.target+"/") + " is absent)"
		// A path repository is this checkout's own copy of the package, whose
		// sources and autoload rules can differ between branches. It has to be
		// the same package.
		case packageName(p.source+"/"+rel) != packageName(real):
			problem = link + " reaches " + rel + ", whose package name differs here"
		default:
			return nil
		}
		return filepath.SkipAll
	})
	return problem
}

// packageName is the name in a composer.json, empty without one.
func packageName(dir string) string {
	var manifest composerPackage
	readJSON(dir+"/composer.json", &manifest)
	return manifest.Name
}

// vendorItems is what a copy carries, relative to vendor/: Composer's own
// directory, its loader and bin, the generated files at the top, and every
// package of the inventory. Anything else is no dependency Composer knows of.
func vendorItems(vendor string, inv inventory) []string {
	items := []string{"composer", "autoload.php"}
	entries, _ := os.ReadDir(vendor)
	for _, entry := range entries {
		if entry.Type().IsRegular() || entry.Name() == "bin" {
			items = append(items, entry.Name())
		}
	}
	if inv.Packages != nil {
		for _, pkg := range *inv.Packages {
			if pkg.Type == "metapackage" || pkg.InstallPath == nil || *pkg.InstallPath == "" {
				continue
			}
			// A path outside vendor/ is an evidence gap the operator can accept.
			// It is still never copied.
			if rel, err := filepath.Rel(vendor, filepath.Join(vendor, "composer", *pkg.InstallPath)); err == nil && filepath.IsLocal(rel) && rel != "." {
				items = append(items, rel)
			}
		}
	}
	slices.Sort(items)
	return slices.Compact(items)
}

// vendorSkipped lists what a copy leaves behind, two levels deep.
func vendorSkipped(vendor string, items []string) []string {
	var skipped []string
	entries, _ := os.ReadDir(vendor)
	for _, entry := range entries {
		name := entry.Name()
		if slices.Contains(items, name) {
			continue
		}
		if !entry.IsDir() {
			skipped = append(skipped, name)
			continue
		}
		below, _ := os.ReadDir(vendor + "/" + name)
		for _, entry := range below {
			if path := name + "/" + entry.Name(); !slices.Contains(items, path) {
				skipped = append(skipped, path)
			}
		}
	}
	return skipped
}

// sameAutoload compares the autoload rules of the two checkouts. They are
// code of the project, which the copied loader carries and only
// "composer dump-autoload" makes right for this branch.
func sameAutoload(source, target string) bool {
	rules := func(dir string) string {
		var manifest struct {
			Autoload any `json:"autoload"`
			Dev      any `json:"autoload-dev"`
		}
		readJSON(dir+"/composer.json", &manifest)
		text, _ := json.Marshal(manifest)
		return string(text)
	}
	return rules(source) == rules(target)
}
