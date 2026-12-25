package treescan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/superbiche/safe/internal/audittool"
	"github.com/superbiche/safe/internal/discovery"
	"github.com/superbiche/safe/internal/ecoaudit"
	"github.com/superbiche/safe/internal/grypedb"
	"github.com/superbiche/safe/internal/host"
	"github.com/superbiche/safe/internal/scanreport"
	"github.com/superbiche/safe/internal/tomlread"
)

// collector runs the scanners over project trees of the machine it runs on.
type collector struct {
	h         *host.Host
	ctx       context.Context
	tools     *audittool.Finder
	work      string // a private directory its owner removes
	empty     string // an empty directory scanners start in, away from project configs
	osvConfig string // an empty osv-scanner config file that overrides per-directory toml
	private   *private
	pip       []string // the requirement files the command named
	localDB   bool     // grype uses its database as it is
	quiet     bool     // discovery prints nothing
}

func (c *collector) emptyDir() (string, error) {
	if c.empty != "" {
		return c.empty, nil
	}
	dir, err := os.MkdirTemp(c.work, "cwd.")
	if err != nil {
		return "", err
	}
	c.empty = dir
	return dir, nil
}

func (c *collector) emptyOsvConfig() (string, error) {
	if c.osvConfig != "" {
		return c.osvConfig, nil
	}
	dir, err := os.MkdirTemp(c.work, "osvcfg.")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "osv-scanner.toml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		return "", err
	}
	c.osvConfig = path
	return path, nil
}

// evidence is what the scanners answered, in the documents scanreport reads.
// Another machine sends its own as this JSON.
type evidence struct {
	SBOM      json.RawMessage            `json:"sbom"`
	OSV       json.RawMessage            `json:"osv"`
	Grype     json.RawMessage            `json:"grype"`
	Audits    json.RawMessage            `json:"audits"`
	Source    json.RawMessage            `json:"source,omitempty"` // nil: no source scan
	Lockfiles []scanreport.LockfileCount `json:"lockfiles"`
	NPMLock   bool                       `json:"npm_lock"` // osv-scanner covers an npm lockfile
	Omitted   map[string]int             `json:"omitted"`
	// NotEntered are the directories of another machine's files that the scan left out.
	NotEntered []string `json:"not_entered,omitempty"`
}

// collect runs every scanner. base is the project tree, and read what syft
// catalogs: base, or a copy with the files of the scan only. An SBOM that is
// already there is kept. sources are the files of the source scan, nil for
// every file of read.
func (c *collector) collect(ev *evidence, base, read string, inv *discovery.Inventory, mode string, sources []string) error {
	doc, counts := c.osv(inv.Lockfiles)
	var err error
	if ev.OSV, err = json.Marshal(doc); err != nil {
		return err
	}
	if mode == "deps" {
		ev.Source = noSourceScan("source scan disabled in deps-only mode")
	} else if ev.Source, err = sourceScan(base, read, sources, inv.Remote); err != nil {
		return err
	}
	if ev.SBOM == nil {
		var excludes []string
		if read == base {
			excludes = inv.Excludes
		}
		ev.SBOM = c.syft(read, excludes)
	}
	ev.Lockfiles = lockfileCounts(base, inv.Lockfiles, counts, ev.SBOM)
	ev.Grype = c.grype(ev.SBOM)
	if ev.Audits, err = c.ecosystems(base, inv); err != nil {
		return fmt.Errorf("cannot assemble ecosystem audits (%v); this scan produced no verdict", err)
	}
	ev.Omitted, ev.NotEntered = c.private.omitted, inv.Remote
	ev.NPMLock = slices.ContainsFunc(inv.Lockfiles, func(file string) bool {
		name := filepath.Base(file)
		return name != "bun.lockb" && lockfileEcosystem(name) == "npm"
	})
	return c.ctx.Err()
}

// lockfileCounts sets what osv-scanner read in each lockfile beside what the
// inventory found there.
func lockfileCounts(base string, files []string, osv map[string]int, sbom []byte) []scanreport.LockfileCount {
	var inventory struct {
		Components []struct {
			Properties []struct{ Name, Value string }
		}
	}
	_ = json.Unmarshal(sbom, &inventory)
	syft := map[string]int{}
	for _, component := range inventory.Components {
		for _, property := range component.Properties {
			if strings.HasPrefix(property.Name, "syft:location:") && strings.HasSuffix(property.Name, ":path") {
				syft[strings.TrimPrefix(property.Value, "/")]++
			}
		}
	}
	rows := []scanreport.LockfileCount{}
	for _, in := range discovery.LockInputs(files, nil) {
		rel, err := filepath.Rel(base, in.Path)
		if err != nil || in.Kind != "lock" && in.Kind != "drop" {
			continue
		}
		row := scanreport.LockfileCount{Path: rel}
		if n, ok := osv[in.Path]; ok {
			row.OSV = &n
		}
		if len(inventory.Components) > 0 {
			n := syft[rel]
			row.Syft = &n
		}
		rows = append(rows, row)
	}
	return rows
}

type osvResult struct {
	Results []json.RawMessage `json:"results"`
	Error   string            `json:"error,omitempty"`
	Partial string            `json:"partial,omitempty"`
	Skipped string            `json:"skipped,omitempty"`
	Reason  string            `json:"skip_reason,omitempty"`
}

// The words osv-scanner prints when every lockfile it read holds no package.
// It then fails with an empty output, which is a clean answer. Another wording
// only makes a clean project look unscanned, never the reverse.
const noPackages = "No package sources found"

// osv asks osv-scanner about the lockfiles. counts is how many packages it
// read in each one it could read.
func (c *collector) osv(files []string) (doc osvResult, counts map[string]int) {
	doc.Results = []json.RawMessage{}
	scanner := c.tools.Resolve("osv-scanner")
	if scanner == "" {
		doc.Skipped, doc.Reason = "osv-scanner unavailable", "scanner_unavailable"
		return doc, nil
	}
	var scannable, dropped, hidden []string
	origin := map[string]string{} // what the scanner reads -> the project's file
	for _, in := range discovery.LockInputs(files, nil) {
		switch in.Kind {
		case "drop":
			dropped = append(dropped, in.Path)
		case "lock":
			file, ok := c.private.lockfile(in.Path)
			if !ok {
				hidden = append(hidden, in.Path)
				continue
			}
			scannable = append(scannable, file.path)
			origin[file.path] = in.Path
		}
	}
	if len(scannable)+len(dropped)+len(hidden) == 0 {
		doc.Skipped, doc.Reason = "no lockfiles discovered", "no_lockfiles"
		return doc, nil
	}
	if len(scannable) == 0 && len(hidden) == 0 {
		audittool.Warnf(c.h, "osv-scanner has no reader for the discovered lockfiles (%s); dependency coverage for them is missing", strings.Join(dropped, ", "))
		doc.Skipped, doc.Reason = "no osv-parseable lockfile among those discovered: "+labels(dropped), "no_parseable_lockfiles"
		return doc, nil
	}
	audittool.Verbosef(c.h, "osv-scanner=%s lockfiles=%d dropped=%d", scanner, len(scannable), len(dropped))
	var failed []string
	if len(scannable) > 0 {
		doc.Results, failed = c.osvFiles(scanner, scannable, origin)
		if len(failed) == len(scannable) {
			return osvResult{Results: []json.RawMessage{}, Error: "osv-scanner failed"}, nil
		}
	}
	counts = map[string]int{}
	for _, file := range scannable {
		if !slices.Contains(failed, file) {
			counts[origin[file]] = 0
		}
	}
	for _, raw := range doc.Results {
		var result struct {
			Source   struct{ Path string }
			Packages []struct{}
		}
		if json.Unmarshal(raw, &result) == nil {
			if path, ok := origin[result.Source.Path]; ok {
				counts[path] += len(result.Packages)
			}
		}
	}
	// One note for every kind of loss: a second one must not replace the first.
	// A note never holds a path, whose words could be read as a failure: it
	// names lockfile formats, and the line for the operator has the paths.
	var notes []string
	for _, file := range failed {
		dropped = append(dropped, origin[file])
	}
	if len(dropped) > 0 {
		audittool.Warnf(c.h, "osv-scanner could not read %s; those dependencies are not covered by this scan", strings.Join(dropped, ", "))
		notes = append(notes, "osv-scanner could not read: "+labels(dropped))
	}
	if len(hidden) > 0 {
		audittool.Warnf(c.h, "osv-scanner was not given %s: a private package could not be left out; those dependencies are not covered by this scan", strings.Join(hidden, ", "))
		notes = append(notes, "not given to osv-scanner, a private package could not be left out: "+labels(hidden))
	}
	doc.Partial = strings.Join(notes, "; ")
	return doc, counts
}

// hasNoPackages reports whether stderr carries osv-scanner's empty-scan line
// without an extractor or enricher error whose path might contain those words.
func hasNoPackages(stderr []byte) bool {
	found := false
	for line := range lines(stderr) {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Error running ") || strings.Contains(trimmed, "extraction failed") {
			return false
		}
		if trimmed == noPackages || strings.HasPrefix(trimmed, noPackages+",") {
			found = true
		}
	}
	return found
}

// osvFiles scans the files together. A scanner that stops at one file loses
// the others, so the files are then scanned one by one, and failed names those
// it cannot read.
func (c *collector) osvFiles(scanner string, files []string, origin map[string]string) (results []json.RawMessage, failed []string) {
	cwd, err := c.emptyDir()
	if err != nil {
		audittool.Warnf(c.h, "osv-scanner failed: %v", err)
		return nil, files
	}
	cfg, err := c.emptyOsvConfig()
	if err != nil {
		audittool.Warnf(c.h, "osv-scanner failed: %v", err)
		return nil, files
	}
	scan := func(files []string) ([]json.RawMessage, bool) {
		// --all-packages: a lockfile whose packages are all clean must not look
		// like one the scanner found empty. --config suppresses any
		// osv-scanner.toml in the scanned project.
		args := []string{"scan", "source", "--format", "json", "--all-packages", "--config=" + cfg}
		for _, file := range files {
			args = append(args, "--lockfile="+file)
		}
		cmd := c.tools.Probed(c.ctx, scanner, args...)
		cmd.Dir = cwd
		out, stderr, code := output(cmd)
		// osv-scanner documents 0 (clean), 1 (findings) and 128 (no packages).
		// With --all-packages, error exits such as 127 still emit results with
		// empty vulnerabilities, so only 0 and 1 carry a completed result.
		var doc struct{ Results []json.RawMessage }
		if (code == 0 || code == 1) && json.Unmarshal(out, &doc) == nil && doc.Results != nil {
			return doc.Results, true
		}
		if code == 128 && hasNoPackages(stderr) {
			return nil, true
		}
		if len(files) == 1 {
			name := origin[files[0]]
			if name == "" {
				name = files[0]
			}
			audittool.Warnf(c.h, "osv-scanner failed for %s (exit %d)", name, code)
			audittool.Warnf(c.h, "osv-scanner stderr: %s", audittool.Clean(extract(stderr, 240)))
		}
		return nil, false
	}
	results, ok := scan(files)
	if !ok && len(files) == 1 {
		return nil, files
	}
	if ok {
		return append([]json.RawMessage{}, results...), nil
	}
	results = []json.RawMessage{}
	for _, file := range files {
		if c.ctx.Err() != nil {
			return nil, files
		}
		one, ok := scan([]string{file})
		if !ok {
			failed = append(failed, file)
		}
		results = append(results, one...)
	}
	return results, failed
}

// labels names the formats of some lockfiles, each once.
func labels(files []string) string {
	var names []string
	for _, file := range files {
		if name := filepath.Base(file); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

func emptySBOM(note string) []byte {
	return []byte(`{"components":[],"metadata":{"tools":[{"name":"safe-audit","note":"` + note + `"}]}}` + "\n")
}

func (c *collector) syft(source string, excludes []string) json.RawMessage {
	if c.tools.Resolve("syft") == "" {
		return emptySBOM("syft unavailable")
	}
	out, err := c.runSyft(source, excludes)
	if err != nil {
		return emptySBOM("syft failed")
	}
	return out
}

func (c *collector) runSyft(source string, excludes []string) (json.RawMessage, error) {
	scanner := c.tools.Resolve("syft")
	if scanner == "" {
		return nil, errors.New("syft unavailable")
	}
	cwd, err := c.emptyDir()
	if err != nil {
		audittool.Warnf(c.h, "syft failed for %s: %v", source, err)
		return nil, err
	}
	args := []string{"dir:" + source, "-o", "cyclonedx-json"}
	for _, pattern := range excludes {
		args = append(args, "--exclude", pattern)
	}
	audittool.Verbosef(c.h, "syft=%s source=%s excludes=%d", scanner, source, len(excludes))
	cmd := c.tools.Probed(c.ctx, scanner, args...)
	cmd.Dir = cwd
	out, stderr, code := output(cmd)
	if code != 0 {
		audittool.Warnf(c.h, "syft failed for %s (exit %d): %s", source, code, audittool.Clean(extract(stderr, 240)))
		return nil, fmt.Errorf("syft failed (exit %d)", code)
	}
	var doc struct {
		Components []json.RawMessage `json:"components"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.Components == nil {
		audittool.Warnf(c.h, "syft failed for %s: output missing components array", source)
		return nil, errors.New("syft output missing components array")
	}
	return out, nil
}

// grype matches an inventory against its own database, which asks nobody. It
// gets no private package all the same: the advisories of a public package of
// that name say nothing about it.
func (c *collector) grype(sbom []byte) json.RawMessage {
	scanner := c.tools.Resolve("grype")
	if scanner == "" {
		return []byte(`{"matches":[],"skipped":"grype unavailable"}` + "\n")
	}
	failed := []byte(`{"matches":[],"error":"grype failed"}` + "\n")
	cwd, err := c.emptyDir()
	if err != nil {
		audittool.Warnf(c.h, "grype failed: %v", err)
		return failed
	}
	file, err := c.private.write("grype.", "sbom.json", string(c.private.inventory(sbom)))
	if err != nil {
		audittool.Warnf(c.h, "grype failed: %v", err)
		return failed
	}
	c.cleanDownloads()
	cmd := c.tools.Probed(c.ctx, scanner, "sbom:"+file, "-o", "json", "-q")
	cmd.Dir = cwd
	if c.localDB {
		// Its caller has a deadline that a download of the database would eat.
		cmd.Env = append(cmd.Env, "GRYPE_DB_AUTO_UPDATE=false")
	}
	out, stderr, code := output(cmd)
	if code != 0 {
		audittool.Warnf(c.h, "grype failed (exit %d): %s", code, audittool.Clean(extract(stderr, 240)))
		return failed
	}
	var doc struct {
		Matches []json.RawMessage `json:"matches"`
	}
	if json.Unmarshal(out, &doc) != nil || doc.Matches == nil {
		audittool.Warnf(c.h, "grype failed: output missing matches array")
		return failed
	}
	return out
}

func (c *collector) cleanDownloads() {
	if grypedb.Clean(c.h.Roots.Home, time.Now()) != nil {
		audittool.Warnf(c.h, "could not clean old Grype downloads under the operator home")
	}
}

// ecosystems runs the auditor of each ecosystem on each project root.
func (c *collector) ecosystems(base string, inv *discovery.Inventory) (json.RawMessage, error) {
	rows := []ecoaudit.Row{}
	for _, root := range inv.Roots {
		label, err := filepath.Rel(base, root)
		if err != nil {
			return nil, err
		}
		selected, err := discovery.SelectProject(root, len(c.pip) > 0)
		if err != nil {
			return nil, err
		}
		for _, s := range selected {
			if s.Ecosystem == "npm" && inv.Outside(root) {
				continue
			}
			audittool.Verbosef(c.h, "%s root=%s", s.Scanner, root)
			row := c.audit(s.Scanner, base, root)
			row.Root = label
			rows = append(rows, row)
			if c.ctx.Err() != nil {
				return nil, c.ctx.Err()
			}
		}
	}
	ecoaudit.CoverWorkspaces(base, rows)
	return json.Marshal(rows)
}

func notRun(scanner, status, note string) ecoaudit.Row {
	return ecoaudit.Row{Scanner: scanner, Status: status, Note: &note}
}

func (c *collector) audit(scanner, base, dir string) ecoaudit.Row {
	program := map[string]string{"npm-audit": "npm", "composer-audit": "composer", "cargo-audit": "cargo-audit",
		"govulncheck": "govulncheck", "pip-audit": "pip-audit"}[scanner]
	if program == "" {
		return notRun(scanner, "error", "unknown scanner "+scanner+": audit configuration failed")
	}
	if c.tools.Resolve(program) == "" {
		return notRun(scanner, "skipped", program+" unavailable")
	}
	switch scanner {
	case "npm-audit":
		return c.npm(dir)
	case "composer-audit":
		return c.composer(dir)
	case "cargo-audit":
		return c.cargo(dir)
	case "govulncheck":
		return c.govulncheck(dir)
	}
	return c.pipAudit(base, dir)
}

// in runs an auditor in a directory of the project and reads its answer.
func (c *collector) in(dir, name string, env []string, args ...string) ecoaudit.Output {
	cmd := c.tools.Command(c.ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(cmd.Env, env...)
	raw, stderr, code := output(cmd)
	return ecoaudit.Output{Raw: raw, Stderr: stderr, Exit: code}
}

func (c *collector) npm(dir string) ecoaudit.Row {
	const scanner = "npm-audit"
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return regular(filepath.Join(dir, name)) })
	}
	// npm reads its own lockfile and no other. osv-scanner covers those of pnpm
	// and Yarn. Without any lockfile nothing covers the dependencies.
	if !has("package-lock.json", "npm-shrinkwrap.json") {
		if has("pnpm-lock.yaml", "yarn.lock") {
			return notRun(scanner, "unsupported", "npm audit cannot read pnpm/yarn lockfiles; osv-scanner covers that evidence")
		}
		if has("bun.lock") {
			return notRun(scanner, "unsupported", "npm audit cannot read bun lockfiles; osv-scanner covers that evidence")
		}
		return notRun(scanner, "unsupported", "no lockfile: these npm dependencies are not audited")
	}
	registry, ok := npmRegistry(dir, c.private.view)
	if !ok {
		return notRun(scanner, "unsupported", "the project's .npmrc names a registry of its own, which this audit does not ask; osv-scanner covers the lockfile")
	}
	stage, ok := c.private.stageNpm(dir)
	if !ok {
		return notRun(scanner, "error", "npm audit was not given the lockfile: a private package could not be left out")
	}
	// Every kind of dependency, whatever the operator's configuration leaves out
	// of an install, and one question only: npm must not also look for its own
	// update.
	args := append([]string{"audit", "--json", "--update-notifier=false", "--include=dev", "--include=optional", "--include=peer"}, registry...)
	return ecoaudit.Normalize(scanner, c.in(stage, "npm", nil, args...), "", "")
}

// composer audits what is installed, which can differ from the lockfile. The
// lockfile is read when nothing is installed. The evidence says which one
// decided, for the scan cache: an installed tree has no digest.
//
// Composer runs in a staged directory whose composer.json drops project audit
// and policy ignores, scripts and plugin settings, and always disables plugins
// and scripts on the command line.
func (c *collector) composer(dir string) ecoaudit.Row {
	const scanner = "composer-audit"
	stage, vendor, lockHidden, err := c.stageComposer(dir)
	if err != nil {
		return notRun(scanner, "error", err.Error())
	}
	var env []string
	if c.h.Caller.Get("COMPOSER_VENDOR_DIR") != "" {
		env = []string{"COMPOSER_VENDOR_DIR=" + vendor}
	}
	out := c.in(stage, "composer", env, "audit", "--no-plugins", "--no-scripts", "--no-interaction", "--format=json")
	var answer map[string]json.RawMessage
	_ = json.Unmarshal(out.Raw, &answer)
	if out.Exit == 0 || answer["advisories"] != nil || !bytes.Contains(out.Stderr, []byte("No installed packages found")) ||
		!regular(filepath.Join(dir, "composer.lock")) {
		return ecoaudit.Normalize(scanner, out, "installed", "")
	}
	if lockHidden {
		return notRun(scanner, "error", "composer audit was not given the lockfile: a private package could not be left out")
	}
	out = c.in(stage, "composer", env, "audit", "--locked", "--no-plugins", "--no-scripts", "--no-interaction", "--format=json")
	evidence := "lock"
	// Composer gives the same refusal when it read an installed tree whose
	// packages are gone. A directory that comes back changes that answer.
	if regular(filepath.Join(vendor, "composer", "installed.json")) {
		evidence = "installed"
	}
	return ecoaudit.Normalize(scanner, out, evidence, "audited composer.lock (no installed packages)")
}

// composerAuth are the settings of a project's auth.json that are credentials.
// Composer reads the file as settings, so any other one could hide advisories.
var composerAuth = []string{"bearer", "bitbucket-oauth", "client-certificate", "custom-headers", "forgejo-token",
	"github-oauth", "gitlab-oauth", "gitlab-token", "http-basic"}

// stageComposerAuth copies the credentials of the project's auth.json: the
// repositories of the project can need them.
func stageComposerAuth(dir, stage string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "auth.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var doc map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &doc) != nil {
		return errors.New("the project's auth.json could not be read")
	}
	maps.DeleteFunc(doc, func(name string, _ json.RawMessage) bool { return !slices.Contains(composerAuth, name) })
	if raw, err = json.Marshal(doc); err != nil || os.WriteFile(filepath.Join(stage, "auth.json"), raw, 0o600) != nil {
		return errors.New("the project's auth.json could not be staged")
	}
	return nil
}

// stageComposer copies a sanitized composer.json and any filtered composer.lock
// into a private directory so project audit ignores, plugins and scripts cannot
// suppress findings or run code, and registered private Composer packages never
// reach public Packagist.
func (c *collector) stageComposer(dir string) (stage, vendor string, lockHidden bool, err error) {
	raw, err := os.ReadFile(filepath.Join(dir, "composer.json"))
	if err != nil {
		return "", "", false, errors.New("composer.json could not be read")
	}
	var doc map[string]any
	if json.Unmarshal(raw, &doc) != nil || doc == nil {
		return "", "", false, errors.New("composer.json could not be parsed")
	}
	vendor = c.h.Caller.Get("COMPOSER_VENDOR_DIR")
	cfg, _ := doc["config"].(map[string]any)
	if vendor == "" && cfg != nil {
		if v, ok := cfg["vendor-dir"].(string); ok {
			vendor = v
		}
	}
	if vendor == "" {
		vendor = "vendor"
	}
	if !filepath.IsAbs(vendor) {
		vendor = filepath.Join(dir, vendor)
	}
	if c.private.names["composer"] != nil {
		installed := filepath.Join(vendor, "composer", "installed.json")
		if regular(installed) {
			installedRaw, readErr := os.ReadFile(installed)
			if readErr != nil || c.private.mentions("composer", string(installedRaw)) {
				return "", "", false, errors.New("composer audit was not given the installed tree: a private package could not be left out")
			}
		}
		for _, depKey := range []string{"require", "require-dev", "replace", "provide", "conflict", "suggest"} {
			if deps, ok := doc[depKey].(map[string]any); ok {
				for k := range deps {
					if c.private.starts("composer", k) {
						delete(deps, k)
					}
				}
			}
		}
		if name, ok := doc["name"].(string); ok && c.private.starts("composer", name) {
			doc["name"] = "safe/private-omitted"
		}
	}
	delete(doc, "scripts")
	delete(doc, "plugins")
	cleanCfg := map[string]any{}
	for k, v := range cfg {
		if k == "audit" || k == "policy" || k == "allow-plugins" {
			continue
		}
		cleanCfg[k] = v
	}
	cleanCfg["vendor-dir"] = vendor
	doc["config"] = cleanCfg
	stagedJSON, err := json.Marshal(doc)
	if err != nil {
		return "", "", false, errors.New("composer.json could not be staged")
	}
	stage, err = os.MkdirTemp(c.work, "composer.")
	if err != nil {
		return "", "", false, errors.New("composer audit scratch directory failed")
	}
	if err := os.WriteFile(filepath.Join(stage, "composer.json"), stagedJSON, 0o600); err != nil {
		return "", "", false, errors.New("composer.json could not be staged")
	}
	if err := stageComposerAuth(dir, stage); err != nil {
		return "", "", false, err
	}
	lockPath := filepath.Join(dir, "composer.lock")
	if regular(lockPath) {
		file, ok := c.private.lockfile(lockPath)
		if !ok {
			lockHidden = true
		} else {
			lockRaw, err := os.ReadFile(file.path)
			if err != nil || os.WriteFile(filepath.Join(stage, "composer.lock"), lockRaw, 0o600) != nil {
				return "", "", false, errors.New("composer.lock could not be staged")
			}
		}
	}
	return stage, vendor, lockHidden, nil
}

// cargo names the lockfile: without one, cargo-audit would write it. The
// lockfile is staged in an empty private directory so a project's
// .cargo/audit.toml cannot ignore advisories or point to a fake database.
// The scanner is started by its own path. Through cargo, the first cargo-audit
// of the caller's PATH would answer, which can be a file of the project.
func (c *collector) cargo(dir string) ecoaudit.Row {
	lockPath := filepath.Join(dir, "Cargo.lock")
	if !regular(lockPath) {
		return notRun("cargo-audit", "skipped", "Cargo.lock missing: Rust dependencies at this root were not audited; provide the lockfile and retry")
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return notRun("cargo-audit", "error", "Cargo.lock could not be read")
	}
	stage, err := os.MkdirTemp(c.work, "cargo.")
	if err != nil || os.WriteFile(filepath.Join(stage, "Cargo.lock"), raw, 0o600) != nil {
		return notRun("cargo-audit", "error", "Cargo.lock could not be staged")
	}
	return ecoaudit.Normalize("cargo-audit", c.in(stage, "cargo-audit", nil, "audit", "--json", "--file", "Cargo.lock"), "", "")
}

// govulncheck loads the packages of the project, and Go downloads the modules
// that are not on this machine. The private ones must not be asked from the
// public proxy.
func (c *collector) govulncheck(dir string) ecoaudit.Row {
	var env []string
	if registries := c.private.view.Registries("go"); len(registries) > 0 {
		var names []string
		for _, registry := range registries {
			names = append(names, registry.Namespace...)
		}
		registered := strings.Join(names, ",")
		// These variables replace what `go env -w` holds, so its value stays.
		probe := c.tools.Probed(c.ctx, "go", "env", "GOPRIVATE", "GONOPROXY", "GONOSUMDB")
		probe.Path, probe.Err = searchPath(probe.Env, "go"), nil
		probe.Dir = dir
		out, _, _ := output(probe)
		values := append(strings.Split(string(out), "\n"), "", "", "")
		for i, name := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
			value := registered
			if values[i] != "" {
				value = values[i] + "," + registered
			}
			env = append(env, name+"="+value)
		}
	}
	return ecoaudit.Normalize("govulncheck", c.in(dir, "govulncheck", env, "-json", "./..."), "", "")
}

func (c *collector) pipAudit(base, dir string) ecoaudit.Row {
	const scanner = "pip-audit"
	if root := uvWorkspace(base, dir); root != "" && len(c.pip) == 0 {
		row := notRun(scanner, "covered", "covered by the workspace root's uv.lock")
		row.CoveredBy, _ = filepath.Rel(base, root)
		return row
	}
	targets, unread, err := c.private.pipTargets(dir, c.pip)
	if err != nil {
		return notRun(scanner, "error", "the Python requirements of this project could not be read")
	}
	if len(targets) == 0 && len(unread) == 0 {
		if regular(filepath.Join(dir, "uv.lock")) || regular(filepath.Join(dir, "poetry.lock")) {
			return notRun(scanner, "ok", "the lockfile installs no public package")
		}
		return notRun(scanner, "skipped", "no supported python audit target found")
	}
	var answers []ecoaudit.PipTarget
	for _, target := range targets {
		answers = append(answers, ecoaudit.PipTarget{Name: filepath.Base(target.name),
			Output: c.in("", "pip-audit", nil, append(target.args, "-f", "json")...)})
	}
	row := notRun(scanner, "partial", "")
	if len(answers) > 0 {
		row = ecoaudit.NormalizePip(answers)
	}
	if len(unread) > 0 {
		note := "not audited, a private package could not be left out: " + strings.Join(unread, ", ")
		if row.Note != nil && *row.Note != "" {
			note = *row.Note + "; " + note
		}
		if row.Status == "ok" {
			row.Status = "partial"
		}
		row.Note = &note
	}
	return row
}

// searchPath finds a program where a tool started with env would find it.
func searchPath(env []string, name string) string {
	for _, entry := range env {
		if path, ok := strings.CutPrefix(entry, "PATH="); ok {
			for dir := range strings.SplitSeq(path, ":") {
				if candidate := filepath.Join(dir, name); filepath.IsAbs(dir) && host.Executable(candidate) {
					return candidate
				}
			}
		}
	}
	return "/nonexistent/" + name
}

// uvWorkspace returns the directory whose uv.lock lists dir as a member of its
// workspace, empty when there is none.
func uvWorkspace(base, dir string) string {
	if regular(filepath.Join(dir, "uv.lock")) || !regular(filepath.Join(dir, "pyproject.toml")) {
		return ""
	}
	for root := dir; root != base && len(root) > len(base); {
		root = filepath.Dir(root)
		raw, err := os.ReadFile(filepath.Join(root, "uv.lock"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		rel, relErr := filepath.Rel(root, dir)
		if err != nil || relErr != nil {
			return ""
		}
		doc, err := tomlread.Parse(raw)
		if err != nil {
			return ""
		}
		entries, whole := doc.Tables("package")
		if !whole {
			return ""
		}
		for _, entry := range entries {
			source := entry.Table("source")
			for _, kind := range []string{"editable", "virtual"} {
				if member := source.Text(kind); member != "" && filepath.Clean(member) == rel {
					return root
				}
			}
		}
		return ""
	}
	return ""
}
